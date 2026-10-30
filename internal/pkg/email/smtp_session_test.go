package email

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type smtpStateSG struct {
	data   []byte
	server bool
}

func (s smtpStateSG) Lengths() (int, int)                  { return len(s.data), 0 }
func (s smtpStateSG) Fetch(n int) []byte                   { return s.data[:n] }
func (s smtpStateSG) KeepFrom(int)                         {}
func (s smtpStateSG) CaptureInfo(int) gopacket.CaptureInfo { return gopacket.CaptureInfo{} }
func (s smtpStateSG) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return reassembly.TCPFlowDirection(s.server), false, false, 0
}
func (s smtpStateSG) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }

func TestSMTPSessionRequiresNative354BeforeBodyAndValidReplyFraming(t *testing.T) {
	for _, response := range []string{"", "550 rejected\r\n", "354X malformed\r\n", "250-more\r\n354 wrong\r\n"} {
		t.Run(response, func(t *testing.T) {
			s := newSMTPSession(4096)
			require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\n")}))
			if response != "" {
				s.observe(smtpStateSG{data: []byte(response), server: true})
			}
			accepted := s.observe(smtpStateSG{data: []byte("Subject: forbidden\r\n\r\nbody\r\n.\r\n")})
			if response != "550 rejected\r\n" {
				require.False(t, accepted)
			}
			s.end()
			require.False(t, s.waitData(context.Background(), 6))
		})
	}
	s := newSMTPSession(4096)
	require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\n")}))
	require.True(t, s.observe(smtpStateSG{data: []byte("354-more\r\n354 continue\r\n"), server: true}))
	require.True(t, s.waitData(context.Background(), 6))
	require.Equal(t, int64(0), s.data[6].replyBegin)
	require.Equal(t, int64(len("354-more\r\n354 continue\r\n")), s.data[6].replyEnd)
	require.True(t, s.observe(smtpStateSG{data: []byte("Subject: accepted\r\n\r\nbody\r\n.\r\n")}))
}

func TestSMTPSessionDescriptorReservationsNeverExceedConfiguredEnvelope(t *testing.T) {
	for _, limit := range []int{1, 63, 64, 127, 128, 129} {
		s := newSMTPSession(limit)
		accepted := s.observe(smtpStateSG{data: []byte("DATA\r\n")})
		require.LessOrEqual(t, len(s.buffers[0])+len(s.buffers[1])+64*len(s.commands)+64*len(s.data), limit)
		require.Equal(t, limit >= 128, accepted)
	}
}

func TestSMTPSessionBoundsCumulativeMultilineReplyEvidence(t *testing.T) {
	s := newSMTPSession(256)
	require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\n")}))
	refused := false
	for i := 0; i < 100; i++ {
		if !s.observe(smtpStateSG{data: []byte("354-more\r\n"), server: true}) {
			refused = true
			break
		}
	}
	require.True(t, refused, "short reply lines cannot bypass the cumulative evidence budget")
	require.LessOrEqual(t, len(s.buffers[0])+len(s.buffers[1])+64*len(s.commands)+64*len(s.data)+s.heldReplyBytes, s.limit)
	s.end()
	require.False(t, s.waitData(context.Background(), 6))
}

func TestSMTPSessionReplyCannotBindToLaterCapturedCommand(t *testing.T) {
	for _, prefix := range []string{"354 earlier ", "354-earlier\r\n"} {
		t.Run(prefix, func(t *testing.T) {
			s := newSMTPSession(4096)
			require.True(t, s.observe(smtpStateSG{data: []byte(prefix), server: true}))
			require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\n")}))
			tail := "continued\r\n"
			if strings.HasSuffix(prefix, "\n") {
				tail = "354 continue\r\n"
			}
			require.True(t, s.observe(smtpStateSG{data: []byte(tail), server: true}))
			require.False(t, s.observe(smtpStateSG{data: []byte("Subject: forbidden\r\n\r\nbody\r\n.\r\n")}))
			s.end()
			require.False(t, s.waitData(context.Background(), 6))
		})
	}
}

func TestSMTPFactoryCapturedDataFoldedHeadersDotUnstuffingAndReset(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 100}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	commands := "MAIL FROM:<old@example.test>\r\nRCPT TO:<oldrcpt@example.test>\r\nRSET\r\nMAIL FROM:<new@example.test>\r\nRCPT TO:<newrcpt@example.test>\r\nDATA\r\n"
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, commands), time.Unix(100, 0))
	replies := "250 old\r\n250 oldrcpt\r\n250 reset\r\n250 new\r\n250 newrcpt\r\n354 continue\r\n"
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, replies), time.Unix(100, 0))
	body := "Subject: folded\r\n\tcontinued\r\nContent-Type: text/plain\r\n\r\n..hidden\r\n...\r\n.\r\n"
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(commands)), false, body), time.Unix(100, 0))
	a.FlushAll()
	factory.workers.drain()
	complete := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.metadata.Command == "DATA_COMPLETE" {
			complete++
			require.Equal(t, "new@example.test", m.metadata.MailFrom)
			require.Equal(t, []string{"newrcpt@example.test"}, m.metadata.RcptTo)
			require.Equal(t, "folded continued", m.metadata.Subject)
			require.Equal(t, ".hidden\n..", m.metadata.BodyPreview)
			require.Equal(t, 11, m.metadata.BodySize)
		}
	}
	require.Equal(t, 1, complete)
}

func TestSMTPFactoryRejectedDataResetsBeforeFollowingCommands(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, "DATA\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "550 denied\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 107, false, "RSET\r\nMAIL FROM:<fresh@example.test>\r\n"), time.Unix(100, 0))
	a.FlushAll()
	factory.workers.drain()
	found := false
	for len(h.messages) > 0 {
		m := <-h.messages
		require.NotEqual(t, "DATA_COMPLETE", m.metadata.Command)
		if m.metadata.Command == "MAIL" {
			found = true
			require.Equal(t, "fresh@example.test", m.metadata.MailFrom)
		}
	}
	require.True(t, found)
}

func TestSMTPFactoryStartTLSStopsBothPlaintextReadersIncludingQueuedTLS(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, "STARTTLS\r\n"), time.Unix(100, 0))
	// TLS-like bytes deliberately contain plausible line-based commands. They
	// must never become plaintext diagnostics after the successful upgrade.
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "220 Ready\r\n250 forged server\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 111, false, "MAIL FROM:<forged@example.test>\r\n"), time.Unix(100, 0))
	a.FlushAll()
	factory.workers.drain()
	for len(h.messages) > 0 {
		m := <-h.messages
		require.NotEqual(t, "MAIL", m.metadata.Command)
		require.NotEqual(t, 250, m.metadata.ResponseCode)
	}
}

func TestSMTPSessionAUTHContinuationCannotAllocateFakeCommands(t *testing.T) {
	s := newSMTPSession(4096)
	require.True(t, s.observe(smtpStateSG{data: []byte("AUTH LOGIN\r\n")}))
	require.True(t, s.observe(smtpStateSG{data: []byte("334 challenge\r\n"), server: true}))
	require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\nMAIL FROM:<fake@example.test>\r\n")}))
	require.Len(t, s.commands, 1)
	require.Empty(t, s.data)
	require.True(t, s.continuation(int64(len("AUTH LOGIN\r\nDATA\r\n"))))
	require.True(t, s.observe(smtpStateSG{data: []byte("235 authenticated\r\n"), server: true}))
	require.True(t, s.observe(smtpStateSG{data: []byte("DATA\r\n")}))
	require.Len(t, s.data, 1)
	require.True(t, s.observe(smtpStateSG{data: []byte("354 continue\r\n"), server: true}))
	s.end()
}

func TestSMTPFactoryRejectsClientCommandsBeforeSTARTTLSReply(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{CaptureBody: true}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	startTLS := "STARTTLS\r\n"
	premature := "MAIL FROM:<forged@example.test>\r\n"
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, startTLS), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(startTLS)), false, premature), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "550 no upgrade\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(startTLS)+len(premature)), false, "DATA\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 916, false, "354 continue\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(107+len(startTLS)+len(premature)), false, "Subject: forbidden\r\n\r\nbody\r\n.\r\n"), time.Unix(100, 0))
	a.FlushAll()
	factory.workers.drain()
	for len(h.messages) > 0 {
		m := <-h.messages
		require.NotEqual(t, "MAIL", m.metadata.Command)
		require.NotEqual(t, "DATA_COMPLETE", m.metadata.Command)
	}
}

func TestSMTPFactoryRetainsFirstMultiline354LineBeforeFinalReply(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 32)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, "DATA\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "354-first authorization\r\n"), time.Unix(100, 0))
	require.Eventually(t, func() bool {
		for len(h.messages) > 0 {
			m := <-h.messages
			if m.metadata.IsServer {
				return true
			}
		}
		return false
	}, time.Second, time.Millisecond)
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "354-FIRST authorization\r\n354 continue\r\n"), time.Unix(100, 0))
	require.Equal(t, uint64(1), a.LimitStats().ConflictingOverlapEvents)
	a.FlushAll()
	factory.workers.drain()
	for len(h.messages) > 0 {
		require.NotEqual(t, "DATA_COMPLETE", (<-h.messages).metadata.Command)
	}
}
