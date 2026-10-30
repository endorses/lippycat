//go:build cli || all

package email

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestEmailMultiFactoryAdmissionShutdownAndUnknownProtocol(t *testing.T) {
	for _, protocol := range []string{"SMTP", "IMAP", "POP3"} {
		t.Run(protocol, func(t *testing.T) {
			config := MultiProtocolFactoryConfig{MaxGoroutines: 2, MaxPendingBytes: 64, SMTPPorts: map[uint16]bool{25: true}, IMAPPorts: map[uint16]bool{143: true}, POP3Ports: map[uint16]bool{110: true}}
			f := NewMultiProtocolFactory(context.Background(), nil, config)
			defer f.Shutdown()
			port := map[string]uint16{"SMTP": 25, "IMAP": 143, "POP3": 110}[protocol]
			tcp := lifecycleEmailTCP(12345, 0, 100, true, "")
			tcp.DstPort = layers.TCPPort(port)
			tcp.SetInternalPortsForTesting()
			unknown := lifecycleEmailTCP(12345, 12346, 100, true, "")
			require.Nil(t, f.New(lifecycleEmailNet, unknown.TransportFlow(), unknown, nil))
			require.Zero(t, f.GetActiveGoroutines())
			var wg sync.WaitGroup
			streams := make(chan reassembly.Stream, 32)
			for i := 0; i < 32; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); streams <- f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil) }()
			}
			wg.Wait()
			close(streams)
			admitted := 0
			for stream := range streams {
				if stream != nil {
					admitted++
				}
			}
			require.Equal(t, 2, admitted)
			require.Equal(t, int64(2), f.GetActiveGoroutines())
			require.NoError(t, f.Shutdown())
			require.Zero(t, f.GetActiveGoroutines())
			f.workers.mu.Lock()
			require.Empty(t, f.workers.readers)
			f.workers.mu.Unlock()
			require.Nil(t, f.New(lifecycleEmailNet, tcp.TransportFlow(), tcp, nil))
		})
	}
}

func TestEmailMultiFactoryNativeDirectionRoutingAndReplayDrain(t *testing.T) {
	for _, protocol := range []string{"SMTP", "IMAP", "POP3"} {
		for _, serverFirst := range []bool{false, true} {
			t.Run(protocol+map[bool]string{false: "/client_first", true: "/server_first"}[serverFirst], func(t *testing.T) {
				h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 8)}
				f := NewMultiProtocolFactory(context.Background(), h, MultiProtocolFactoryConfig{MaxGoroutines: 2, SMTPPorts: map[uint16]bool{25: true}, IMAPPorts: map[uint16]bool{143: true}, POP3Ports: map[uint16]bool{110: true}})
				a := capture.NewTCPAssembler(f)
				defer f.Shutdown()
				defer a.FlushAll()
				port := layers.TCPPort(map[string]uint16{"SMTP": 25, "IMAP": 143, "POP3": 110}[protocol])
				command := map[string]string{"SMTP": "NOOP\r\n", "IMAP": "A1 NOOP\r\n", "POP3": "NOOP\r\n"}[protocol]
				reply := map[string]string{"SMTP": "250 OK\r\n", "IMAP": "A1 OK done\r\n", "POP3": "+OK done\r\n"}[protocol]
				if serverFirst && protocol == "IMAP" {
					reply = "* OK ready\r\n"
				}
				if serverFirst {
					a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(port, 12345, 900, true, reply), time.Unix(100, 0))
					a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, port, 100, false, command), time.Unix(100, 0))
				} else {
					a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, port, 100, true, command), time.Unix(100, 0))
					a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(port, 12345, 900, false, reply), time.Unix(100, 0))
				}
				// Do not wait for parser scheduling before EOF. Replay shutdown must drain
				// both readers before cancellation and join the canonical shared workers.
				a.FlushAll()
				require.NoError(t, (&replayEmailFactory{f}).Shutdown())
				require.Len(t, h.messages, 2)
				first, second := <-h.messages, <-h.messages
				require.Equal(t, first.session, second.session)
				roles := map[bool]int{}
				for _, m := range []lifecycleEmailMessage{first, second} {
					roles[m.metadata.IsServer]++
					if m.metadata.IsServer {
						require.Equal(t, lifecycleEmailNet.Reverse(), m.flow)
					} else {
						require.Equal(t, lifecycleEmailNet, m.flow)
					}
				}
				require.Equal(t, map[bool]int{false: 1, true: 1}, roles)
				require.Zero(t, f.GetActiveGoroutines())
			})
		}
	}
}

func TestEmailMultiFactoryUsesFullSMTPTransactionParser(t *testing.T) {
	h := &lifecycleEmailHandler{messages: make(chan lifecycleEmailMessage, 8)}
	f := NewMultiProtocolFactory(context.Background(), h, MultiProtocolFactoryConfig{CaptureBody: true, MaxBodySize: 3, SMTPPorts: map[uint16]bool{25: true}})
	a := capture.NewTCPAssembler(f)
	defer f.Shutdown()
	defer a.FlushAll()
	input := "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\n"
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, 100, true, input), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet.Reverse(), lifecycleEmailTCP(25, 12345, 900, false, "250 sender\r\n250 recipient\r\n354 continue\r\n"), time.Unix(100, 0))
	a.Assemble(lifecycleEmailNet, lifecycleEmailTCP(12345, 25, uint32(101+len(input)), false, "Subject: routed\r\n\r\nabcdef\r\n.\r\n"), time.Unix(100, 0))
	a.FlushAll()
	require.NoError(t, (&replayEmailFactory{f}).Shutdown())
	require.Len(t, h.messages, 7)
	complete := 0
	for len(h.messages) > 0 {
		m := <-h.messages
		if m.metadata.Command == "DATA_COMPLETE" {
			complete++
			require.Equal(t, "alice@example.test", m.metadata.MailFrom)
			require.Equal(t, []string{"bob@example.test"}, m.metadata.RcptTo)
			require.Equal(t, "routed", m.metadata.Subject)
			require.Equal(t, "abc", m.metadata.BodyPreview)
			require.Equal(t, 7, m.metadata.BodySize)
		}
	}
	require.Equal(t, 1, complete)
}

func TestMultiProtocolFactoryPreservesNilCLIHandler(t *testing.T) {
	var h *cliEmailHandler
	f := NewMultiProtocolFactory(context.Background(), h, MultiProtocolFactoryConfig{})
	defer f.Shutdown()
	require.Nil(t, f.handler)
}
