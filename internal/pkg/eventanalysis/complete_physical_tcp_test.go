package eventanalysis

import (
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDedicatedTCPSelectionRequiresCompletePhysicalRecords(t *testing.T) {
	profiles := []struct {
		name    string
		port    uint16
		kind    events.Kind
		payload string
	}{
		{"TLS", 18443, events.KindTLS, string(testClientHello())},
		{"HTTP", 18080, events.KindHTTP, "GET /complete HTTP/1.1\r\nHost: example.test\r\n\r\n"},
		{"SMTP", 18825, events.KindSMTP, "Subject: selected\r\n\r\nmessage body\r\n.\r\n"},
	}
	for _, profile := range profiles {
		for _, path := range []string{"direct", "native", "transported"} {
			for _, tunneled := range []bool{false, true} {
				name := profile.name + "/" + path
				if tunneled {
					name += "/VXLAN original"
				}
				t.Run(name, func(t *testing.T) {
					calls := 0
					selectMessage := func() bool {
						calls++
						return true
					}
					var r *Runtime
					var dispatcher *events.Dispatcher
					var sink *memorySink
					switch profile.kind {
					case events.KindTLS:
						r, dispatcher, sink = selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{profile.port}, Selector: TLSMessageSelectorFunc(func(TLSMessageSelectionInput) bool { return selectMessage() })})
					case events.KindHTTP:
						r, dispatcher, sink = selectedHTTPRuntime(t, httpSelectionProfile(HTTPMessageSelectorFunc(func(HTTPMessageSelectionInput) bool { return selectMessage() })))
					case events.KindSMTP:
						r, dispatcher, sink = selectedSMTPRuntime(t, &SMTPConfig{Ports: []uint16{profile.port}, Selector: SMTPMessageSelectorFunc(func(*types.EmailMetadata) bool { return selectMessage() })}, false)
					}

					source := Source{NodeID: "physical-tcp", ProducerSessionID: "session", CaptureEpoch: "pass"}
					at := time.Unix(50000, 0)
					const firstClient, secondClient, server = "192.0.2.20", "192.0.2.21", "192.0.2.80"
					observe := func(client string, reverse bool, seq uint32, flags, payload string, short bool) {
						t.Helper()
						info := inventoryTCPPacket(t, client, server, reverse, seq, 0, flags, payload, at, profile.port)
						at = at.Add(time.Millisecond)
						if tunneled {
							info = tunnelScopePacket(t, info, "vxlan", 7)
							if short {
								// The extracted IPv4/TCP view is complete, but the
								// captured outer record is shorter than its wire extent.
								original := info.Original
								ci := original.CaptureInfo()
								ci.Length += 16
								var err error
								info.Original, err = capture.NewOriginalRecord(original.Data(), original.LinkType(), ci, original.Recipe())
								require.NoError(t, err)
								require.Equal(t, info.Packet.Metadata().CaptureLength, info.Packet.Metadata().Length)
							}
						} else if short {
							info.Packet.Metadata().Length += 16
						}
						observeTunnelScope(t, r, path, source, info, profile.name)
					}
					prologue := func(client string) uint32 {
						observe(client, false, 1000, "S", "", false)
						seq := uint32(1001)
						if profile.kind == events.KindSMTP {
							observe(client, true, 5000, "SA", "", false)
							const commands = "MAIL FROM:<a@example.test>\r\nRCPT TO:<b@example.test>\r\nDATA\r\n"
							observe(client, false, seq, "A", commands, false)
							observe(client, true, 5001, "A", "250 sender\r\n250 recipient\r\n354 continue\r\n", false)
							seq += uint32(len(commands))
						}
						return seq
					}

					firstSeq := prologue(firstClient)
					observe(firstClient, false, firstSeq, "A", profile.payload, true)
					require.Zero(t, calls, "complete-looking content from a short record cannot select")

					secondSeq := prologue(secondClient)
					split := len(profile.payload) / 2
					prefix, suffix := profile.payload[:split], profile.payload[split:]
					observe(secondClient, false, secondSeq, "A", prefix, true)
					observe(secondClient, false, secondSeq+uint32(split), "A", suffix, false)
					require.Zero(t, calls, "a complete continuation cannot validate a short predecessor")
					observe(secondClient, false, secondSeq, "A", prefix, false)
					require.Equal(t, 1, calls, "a fully captured retransmission fills the gap")

					completed, firstConnection := 0, uint64(0)
					for _, ev := range selectionEvents(t, r, dispatcher, sink) {
						if ev.Kind() == profile.kind {
							completed++
							require.Equal(t, netip.MustParseAddr(secondClient), ev.Envelope().Flow.SourceAddress)
						}
						if conn, ok := ev.(events.ConnEvent); ok && conn.Envelope().Flow.SourceAddress == netip.MustParseAddr(firstClient) {
							firstConnection += conn.OriginPackets
						}
					}
					require.Equal(t, 1, completed)
					want := uint64(2)
					if profile.kind == events.KindSMTP {
						want++
					}
					require.Equal(t, want, firstConnection, "connection observation includes the short capture")
					require.Zero(t, r.ReassemblyRetentionStats().Used)
				})
			}
		}
	}
}
