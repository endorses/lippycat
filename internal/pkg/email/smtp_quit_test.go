package email

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSMTPSessionQuitKeepsEarlierReplyAssociation(t *testing.T) {
	s := newSMTPSession(4096)
	command := "MAIL FROM:<old@example.test>\r\nQUIT\r\n"
	require.True(t, s.observe(smtpStateSG{data: []byte(command + "MAIL FROM:<forged@example.test>\r\nDATA\r\n")}))
	require.True(t, s.quitReached(false, int64(len(command))))
	require.False(t, s.quitReached(true, 0))
	require.Len(t, s.commands, 2, "post-QUIT input must not allocate commands or decisions")
	require.Empty(t, s.data)
	// An unrelated 221 belongs to the older MAIL, not QUIT. A multiline
	// response to QUIT is complete only at its final matching line.
	require.True(t, s.observe(smtpStateSG{server: true, data: []byte("221 old command\r\n221-partial\r\n")}))
	require.False(t, s.quitReached(true, s.next[1]))
	require.Len(t, s.commands, 1)
	require.True(t, s.observe(smtpStateSG{server: true, data: []byte("221 complete\r\n354 forged\r\n")}))
	require.True(t, s.quitReached(true, s.next[1]))
	require.Empty(t, s.commands)
	require.Empty(t, s.data)
	// Terminal bytes are not SMTP line framing and consume no control budget.
	before := s.controlBytesLocked()
	require.True(t, s.observe(smtpStateSG{data: []byte(strings.Repeat("x", 8192))}))
	require.True(t, s.observe(smtpStateSG{server: true, data: []byte(strings.Repeat("y", 8192))}))
	require.Equal(t, before, s.controlBytesLocked())
}

func TestSMTPSessionAuthContinuationCannotTerminateWithQuitText(t *testing.T) {
	s := newSMTPSession(4096)
	require.True(t, s.observe(smtpStateSG{data: []byte("AUTH LOGIN\r\n")}))
	require.True(t, s.observe(smtpStateSG{server: true, data: []byte("334 challenge\r\n")}))
	require.True(t, s.observe(smtpStateSG{data: []byte("QUIT\r\n")}))
	require.False(t, s.quitReached(false, s.next[0]), "AUTH continuation text is not a command")
	require.True(t, s.continuation(s.next[0]))
}

func TestSMTPFactoryQuitDrainsBothDirectionsWithoutInterpretingTails(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 64)}
	factory := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{MaxPendingBytes: 4096}).(*smtpStreamFactory)
	a := capture.NewTCPAssembler(factory)
	defer factory.Shutdown()
	defer a.FlushAll()
	seq := [2]uint32{100, 900}
	feed := func(server bool, text string) {
		i, src, dst, network := 0, layers.TCPPort(12345), layers.TCPPort(25), lifecycleEmailNet
		if server {
			i, src, dst, network = 1, dst, src, network.Reverse()
		}
		a.Assemble(network, lifecycleEmailTCP(src, dst, seq[i], false, text), time.Unix(100, 0))
		seq[i] += uint32(len(text))
	}
	feed(false, "MAIL FROM:<valid@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n")
	feed(true, "250 sender\r\n250 recipient\r\n354 continue\r\n")
	// QUIT inside DATA is ordinary body text; only the later command closes
	// interpretation. Server approval remains valid even if that reader leads.
	feed(false, "Subject: selected\r\n\r\nQUIT\r\n.\r\nQUIT\r\nMAIL FROM:<forged@example.test>\r\nDATA\r\n")
	feed(true, "250 accepted\r\n221-first\r\n221 closing\r\n354 forged\r\n")
	feed(false, "Subject: forged\r\n\r\nforged\r\n.\r\n"+strings.Repeat("\x00", 8192))
	feed(true, "250 forged\r\n"+strings.Repeat("\x00", 8192))
	a.FlushAll()
	factory.workers.drain()
	completed, quit, closing := 0, 0, 0
	for len(h.messages) > 0 {
		m := (<-h.messages).metadata
		require.NotEqual(t, "forged@example.test", m.MailFrom)
		if m.Command == "DATA_COMPLETE" {
			completed++
			require.Equal(t, "selected", m.Subject)
			require.Equal(t, "valid@example.test", m.MailFrom)
		}
		if m.Command == "QUIT" {
			quit++
		}
		if m.IsServer && m.ResponseCode == 221 {
			closing++
		}
		if m.IsServer && m.ResponseCode == 354 {
			require.NotContains(t, m.ResponseText, "forged")
		}
	}
	require.Equal(t, 1, completed)
	require.Equal(t, 1, quit)
	require.Equal(t, 2, closing)
}
