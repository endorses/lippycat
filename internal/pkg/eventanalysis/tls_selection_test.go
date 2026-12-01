package eventanalysis

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func selectedTLSRuntime(t *testing.T, cfg *TLSConfig) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("selected-tls")
	require.NoError(t, err)
	d, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, d.Register(sink))
	r, err := New(Config{Dispatcher: d, TLS: cfg})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, d, sink
}

func finishSelectedTLS(t *testing.T, r *Runtime, d *events.Dispatcher, sink *memorySink) []events.TLSEvent {
	t.Helper()
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	var result []events.TLSEvent
	for _, event := range sink.events {
		if ev, ok := event.(events.TLSEvent); ok {
			result = append(result, ev)
		}
	}
	return result
}

func TestTLSCompletedSelectionEveryTCPSplitAndRecordBoundary(t *testing.T) {
	hello := testClientHello()
	for split := 1; split < len(hello); split++ {
		t.Run(fmt.Sprintf("tcp-%d", split), func(t *testing.T) {
			calls := 0
			config := &TLSConfig{Ports: []uint16{18080}, Selector: TLSMessageSelectorFunc(func(in TLSMessageSelectionInput) bool {
				calls++
				require.Equal(t, "ClientHello", in.Metadata.HandshakeType)
				require.NotEmpty(t, in.Metadata.Ja3)
				require.EqualValues(t, 18080, in.DestinationPort)
				require.Equal(t, "192.0.2.1", in.Source.String())
				return true
			})}
			r, d, sink := selectedTLSRuntime(t, config)
			config.Ports[0] = 443 // Runtime owns its configured ports.
			source := Source{NodeID: "selected-tls", CaptureSource: "split"}
			at := time.Unix(100, 0)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18080, 1000, true, nil, at)))
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18080, 1001, false, hello[:split], at)))
			require.Zero(t, calls)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18080, uint32(1001+split), false, hello[split:], at.Add(time.Second))))
			require.Equal(t, 1, calls)
			require.Len(t, finishSelectedTLS(t, r, d, sink), 1)
		})
	}
	for split := 1; split < len(hello)-5; split++ {
		t.Run(fmt.Sprintf("record-%d", split), func(t *testing.T) {
			r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{18443}})
			first := pendingTLSRecord(hello[5 : 5+split])
			second := pendingTLSRecord(hello[5+split:])
			source, at := Source{NodeID: "selected-tls", CaptureSource: "records"}, time.Unix(101, 0)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18443, 1000, true, nil, at)))
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18443, 1001, false, first, at)))
			require.Zero(t, r.Stats().TLSClientHelloCount)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18443, uint32(1001+len(first)), false, second, at.Add(time.Second))))
			require.Len(t, finishSelectedTLS(t, r, d, sink), 1)
		})
	}
}

func TestTLSCompletedSelectionCoalescedOwnersHaveIndependentGates(t *testing.T) {
	for _, oneRecord := range []bool{false, true} {
		t.Run(fmt.Sprintf("one-record-%t", oneRecord), func(t *testing.T) {
			calls := 0
			r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{18443}, Selector: TLSMessageSelectorFunc(func(TLSMessageSelectionInput) bool { calls++; return calls == 2 })})
			hello := testClientHello()
			var payload []byte
			if oneRecord {
				payload = append(append([]byte(nil), hello...), hello[5:]...)
				binary.BigEndian.PutUint16(payload[3:5], uint16(len(payload)-5))
			} else {
				payload = append(append([]byte(nil), hello...), hello...)
			}
			source, at := Source{NodeID: "selected-tls"}, time.Unix(102, 0)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18443, 1000, true, nil, at)))
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 18443, 1001, false, payload, at)))
			require.Equal(t, 2, calls)
			require.EqualValues(t, 1, r.Stats().TLSClientHelloCount)
			require.Len(t, finishSelectedTLS(t, r, d, sink), 1)
		})
	}
}

func TestTLSCompletedSelectionRefusesUnavailableOrUntrustedMetadata(t *testing.T) {
	calls := 0
	r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{18443}, Selector: TLSMessageSelectorFunc(func(TLSMessageSelectionInput) bool { calls++; return true })})
	source, at := Source{NodeID: "selected-tls"}, time.Unix(103, 0)
	// Metadata-only ingress cannot claim the native-completion marker.
	raw := &data.CapturedPacket{TimestampNs: at.UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 40000, DstPort: 18443, Transport: "tcp", Tls: &data.TLSMetadata{HandshakeType: "ClientHello", Sni: "forged.test", Ja3: "forged"}}}
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
	// Actual complete bytes on another port still have no profile permission.
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40001, 443, 2000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40001, 443, 2001, false, testClientHello(), at)))
	// Neither an incomplete valid prefix nor a nonhello handshake grants fields.
	hello := testClientHello()
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40002, 18443, 3000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40002, 18443, 3001, false, hello[:len(hello)-1], at)))
	nonhello := pendingTLSRecord([]byte{11, 0, 0, 0})
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40003, 18443, 4000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40003, 18443, 4001, false, nonhello, at)))
	require.Zero(t, calls)
	require.Empty(t, finishSelectedTLS(t, r, d, sink))
}

func TestTLSCompletedSelectionRequiresCompleteCaptureRecords(t *testing.T) {
	for _, path := range []string{"native lengths", "native decoder flag", "transported lengths"} {
		t.Run(path, func(t *testing.T) {
			calls := 0
			r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{18443}, Selector: TLSMessageSelectorFunc(func(TLSMessageSelectionInput) bool { calls++; return true })})
			source, at := Source{NodeID: "selected-tls"}, time.Unix(103, 0)
			observe := func(src uint16, seq uint32, syn bool, payload []byte, truncated bool) {
				info := tcpPacket(t, src, 18443, seq, syn, payload, at)
				ci := info.Packet.Metadata()
				ci.CaptureLength, ci.Length = len(info.Packet.Data()), len(info.Packet.Data())
				if truncated && path == "native decoder flag" {
					ci.Truncated = true
				} else if truncated {
					ci.Length += 16
				}
				if path == "transported lengths" {
					raw := &data.CapturedPacket{Data: info.Packet.Data(), LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), TimestampNs: at.UnixNano(), Metadata: capturedTransportMetadata(info.Packet)}
					require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
				} else {
					require.NoError(t, r.ObservePacket(source, info))
				}
				at = at.Add(time.Second)
			}
			hello := testClientHello()
			observe(40000, 1000, true, nil, false)
			observe(40000, 1001, false, hello, true)
			require.Zero(t, calls, "a complete-looking hello in a truncated record cannot select")

			split := len(hello) / 2
			observe(40001, 2000, true, nil, false)
			observe(40001, 2001, false, hello[:split], true)
			observe(40001, 2001+uint32(split), false, hello[split:], false)
			require.Zero(t, calls, "clean final bytes cannot validate a truncated predecessor")
			observe(40001, 2001, false, hello[:split], false)
			require.Equal(t, 1, calls, "a complete retransmission can fill the gap")

			require.Len(t, finishSelectedTLS(t, r, d, sink), 1)
			var packets uint64
			for _, event := range sink.events {
				if conn, ok := event.(events.ConnEvent); ok && conn.Envelope().Flow.SourcePort == 40000 {
					packets += conn.OriginPackets
					require.Equal(t, time.Second, conn.Duration)
				}
			}
			require.EqualValues(t, 2, packets, "connection observation includes the truncated capture")
		})
	}
}

func TestTLSCompletedProfileDoesNotInvokeCallerLazyApplicationDecoder(t *testing.T) {
	r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{18443}})
	base := tcpPacket(t, 40000, 18443, 1000, true, nil, time.Unix(104, 0))
	decodeCalls := 0
	packet := gopacket.NewPacket(base.Packet.Data(), gopacket.DecodeFunc(func([]byte, gopacket.PacketBuilder) error {
		decodeCalls++
		return fmt.Errorf("caller decoder unavailable")
	}), gopacket.Lazy)
	*packet.Metadata() = *base.Packet.Metadata()
	require.NoError(t, r.ObservePacket(Source{NodeID: "selected-tls"}, capture.PacketInfo{Packet: packet, LinkType: base.LinkType}))
	require.Zero(t, decodeCalls)
	require.Empty(t, finishSelectedTLS(t, r, d, sink))
}

func TestTLSCompletedProfileDoesNotGrantOtherApplicationOutput(t *testing.T) {
	r, d, sink := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{53, 123}})
	source, at := Source{NodeID: "selected-tls"}, time.Unix(105, 0)
	for _, port := range []uint16{53, 123} {
		wire := canonicalDNSPayload(t, 1, "unavailable.test", false)
		if port == 123 {
			wire = make([]byte, 48)
			wire[0] = 0x23 // A complete NTP client datagram is still not TLS.
		}
		packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 40000, port, wire, at)
		require.NoError(t, err)
		require.NoError(t, r.ObservePacket(source, packet))
	}
	require.Empty(t, finishSelectedTLS(t, r, d, sink))
	for _, event := range sink.events {
		require.Equal(t, events.KindConn, event.Kind(), "only independent connection accounting may remain")
	}
}
