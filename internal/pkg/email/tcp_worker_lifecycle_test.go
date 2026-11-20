package email

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

var lifecycleEmailNet = gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})

func lifecycleEmailTCP(src, dst layers.TCPPort, seq uint32, syn bool, data string) *layers.TCP {
	tcp := &layers.TCP{SrcPort: src, DstPort: dst, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(data)}}
	tcp.SetInternalPortsForTesting()
	return tcp
}

type lifecycleEmailFixture struct {
	factory  reassembly.StreamFactory
	workers  *emailWorkerLifecycle
	shutdown func() error
	active   func() int64
	port     layers.TCPPort
}

func lifecycleStandaloneFactories() []struct {
	name  string
	build func(context.Context, int) lifecycleEmailFixture
} {
	return []struct {
		name  string
		build func(context.Context, int) lifecycleEmailFixture
	}{
		{"smtp", func(ctx context.Context, max int) lifecycleEmailFixture {
			f := NewSMTPStreamFactory(ctx, nil, SMTPStreamFactoryConfig{MaxGoroutines: max, MaxPendingBytes: 64}).(*smtpStreamFactory)
			return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 25}
		}},
		{"imap", func(ctx context.Context, max int) lifecycleEmailFixture {
			f := NewIMAPStreamFactory(ctx, nil, IMAPStreamFactoryConfig{MaxGoroutines: max, MaxPendingBytes: 64}).(*imapStreamFactory)
			return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 143}
		}},
		{"pop3", func(ctx context.Context, max int) lifecycleEmailFixture {
			f := NewPOP3StreamFactory(ctx, nil, POP3StreamFactoryConfig{MaxGoroutines: max, MaxPendingBytes: 64}).(*pop3StreamFactory)
			return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 110}
		}},
	}
}

func TestEmailFactoriesConcurrentAdmissionAndShutdownJoin(t *testing.T) {
	for _, tc := range lifecycleStandaloneFactories() {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.build(context.Background(), 2)
			defer f.shutdown()
			tcp := lifecycleEmailTCP(12345, f.port, 100, true, "")
			streams := make(chan reassembly.Stream, 32)
			var wg sync.WaitGroup
			for i := 0; i < 32; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); streams <- f.factory.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil) }()
			}
			wg.Wait()
			close(streams)
			admitted := 0
			for s := range streams {
				if s != nil {
					admitted++
				}
			}
			require.Equal(t, 2, admitted)
			require.Equal(t, int64(2), f.active())
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); require.NoError(t, f.shutdown()) }()
			}
			wg.Wait()
			require.Zero(t, f.active())
			f.workers.mu.Lock()
			require.Empty(t, f.workers.readers)
			f.workers.mu.Unlock()
			require.Nil(t, f.factory.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil))
		})
	}
}

func TestEmailFactoriesAdmissionRacingShutdown(t *testing.T) {
	for _, tc := range lifecycleStandaloneFactories() {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.build(context.Background(), 2)
			tcp := lifecycleEmailTCP(12345, f.port, 100, true, "")
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 32; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); <-start; f.factory.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil) }()
			}
			wg.Add(1)
			go func() { defer wg.Done(); <-start; require.NoError(t, f.shutdown()) }()
			close(start)
			wg.Wait()
			require.Zero(t, f.active())
			f.workers.mu.Lock()
			require.Empty(t, f.workers.readers)
			f.workers.mu.Unlock()
		})
	}
}

func TestEmailFactoriesCapOneRefusesReverseAndFencesGeneration(t *testing.T) {
	for _, tc := range lifecycleStandaloneFactories() {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.build(context.Background(), 1)
			a := capture.NewTCPAssembler(f.factory)
			defer f.shutdown()
			defer a.FlushAll()
			a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, f.port, 100, true, "partial"), time.Unix(100, 0))
			f.workers.mu.Lock()
			require.Len(t, f.workers.readers, 1)
			var reader *capture.TCPStreamReader
			for r := range f.workers.readers {
				reader = r
			}
			f.workers.mu.Unlock()
			a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(f.port, 12345, 900, false, "reverse"), time.Unix(100, 0))
			a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(f.port, 12345, 907, false, "again"), time.Unix(100, 0))
			require.True(t, reader.IntegrityFailed())
			require.False(t, reader.BeginHandoff(0), "refused reverse bytes fence semantic publication")
			require.Eventually(t, func() bool { return f.active() == 0 }, time.Second, time.Millisecond)
			stats := f.factory.(interface{ ReaderStats() ReaderStats }).ReaderStats()
			require.EqualValues(t, 1, stats.WorkerLimitRefusals)
			a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, f.port, 108, false, "more"), time.Unix(100, 0))
			require.True(t, reader.IntegrityFailed())
		})
	}
}

type lifecycleEmailMessage struct {
	line, session string
	metadata      *types.EmailMetadata
	flow          gopacket.Flow
}
type lifecycleEmailHandler struct{ messages chan lifecycleEmailMessage }

func (h *lifecycleEmailHandler) HandleSMTPLine(line string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.messages <- lifecycleEmailMessage{line, s, m, f}
}
func (h *lifecycleEmailHandler) HandleIMAPLine(line string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.messages <- lifecycleEmailMessage{line, s, m, f}
}
func (h *lifecycleEmailHandler) HandlePOP3Line(line string, m *types.EmailMetadata, s string, f gopacket.Flow) {
	h.messages <- lifecycleEmailMessage{line, s, m, f}
}

func lifecycleHandledFactory(protocol string, h *lifecycleEmailHandler) lifecycleEmailFixture {
	switch protocol {
	case "SMTP":
		f := NewSMTPStreamFactory(context.Background(), h, SMTPStreamFactoryConfig{MaxGoroutines: 2}).(*smtpStreamFactory)
		return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 25}
	case "IMAP":
		f := NewIMAPStreamFactory(context.Background(), h, IMAPStreamFactoryConfig{MaxGoroutines: 2}).(*imapStreamFactory)
		return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 143}
	default:
		f := NewPOP3StreamFactory(context.Background(), h, POP3StreamFactoryConfig{MaxGoroutines: 2}).(*pop3StreamFactory)
		return lifecycleEmailFixture{f, f.workers, f.Shutdown, f.GetActiveGoroutines, 110}
	}
}

func TestEmailStandaloneNativeDirectionsRoleFlowAndSharedSession(t *testing.T) {
	for _, protocol := range []string{"SMTP", "IMAP", "POP3"} {
		for _, serverFirst := range []bool{false, true} {
			t.Run(protocol+map[bool]string{false: "/client_first", true: "/server_first"}[serverFirst], func(t *testing.T) {
				h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 8)}
				f := lifecycleHandledFactory(protocol, h)
				a := capture.NewTCPAssembler(f.factory)
				defer f.shutdown()
				defer a.FlushAll()
				command := map[string]string{"SMTP": "NOOP\r\n", "IMAP": "A1 NOOP\r\n", "POP3": "NOOP\r\n"}[protocol]
				reply := map[string]string{"SMTP": "250 OK\r\n", "IMAP": "A1 OK done\r\n", "POP3": "+OK done\r\n"}[protocol]
				if serverFirst && protocol == "IMAP" {
					reply = "* OK ready\r\n"
				}
				if serverFirst {
					a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(f.port, 12345, 900, true, reply), time.Unix(100, 0))
					a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, f.port, 100, false, command), time.Unix(100, 0))
				} else {
					a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, f.port, 100, true, command), time.Unix(100, 0))
					a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(f.port, 12345, 900, false, reply), time.Unix(100, 0))
				}
				messages := make([]lifecycleEmailMessage, 0, 2)
				for len(messages) < 2 {
					select {
					case m := <-h.messages:
						messages = append(messages, m)
					case <-time.After(time.Second):
						t.Fatal("directional email handlers did not complete")
					}
				}
				require.Equal(t, messages[0].session, messages[1].session)
				roles := map[bool]int{}
				for _, m := range messages {
					roles[m.metadata.IsServer]++
					if m.metadata.IsServer {
						require.Equal(t, lifecycleEmailNet.Reverse(), m.flow)
					} else {
						require.Equal(t, lifecycleEmailNet, m.flow)
					}
				}
				require.Equal(t, map[bool]int{false: 1, true: 1}, roles)
				a.FlushAll()
				f.workers.drain()
				require.Zero(t, f.active())
				require.Empty(t, h.messages)
			})
		}
	}
}
