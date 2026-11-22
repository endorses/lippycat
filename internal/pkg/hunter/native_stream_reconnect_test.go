//go:build all

package hunter

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type reconnectTLSProcessor struct {
	*tlscapture.PacketProcessor
	processed chan struct{}
}

func (p *reconnectTLSProcessor) ProcessPacket(info capture.PacketInfo) bool {
	result := p.PacketProcessor.ProcessPacket(info)
	p.processed <- struct{}{}
	return result
}

type reconnectMailProcessor struct {
	*email.EmailPacketProcessor
	processed chan struct{}
}

func (p *reconnectMailProcessor) ProcessPacket(info capture.PacketInfo) bool {
	result := p.EmailPacketProcessor.ProcessPacket(info)
	p.processed <- struct{}{}
	return result
}

func reconnectProcessed(t *testing.T, processed <-chan struct{}, count int) {
	t.Helper()
	for range count {
		select {
		case <-processed:
		case <-time.After(5 * time.Second):
			t.Fatal("actual native packet processing did not finish")
		}
	}
}

// Preserve the actual captured bytes, but move a synthetic fixture into a
// specified physical interval. The shared fixture supplies actual live scope.
func reconnectRetime(originals []capture.PacketInfo, at time.Time) []capture.PacketInfo {
	result := append([]capture.PacketInfo(nil), originals...)
	for i := range result {
		packet := gopacket.NewPacket(append([]byte(nil), result[i].Packet.Data()...), result[i].LinkType, gopacket.Default)
		packet.Metadata().CaptureInfo = result[i].Packet.Metadata().CaptureInfo
		packet.Metadata().Timestamp = at.Add(time.Duration(i) * time.Millisecond)
		result[i].Packet = packet
	}
	return result
}

func reconnectFreshFlow(t *testing.T, originals []capture.PacketInfo, serverPort uint16, at time.Time) []capture.PacketInfo {
	t.Helper()
	result := reconnectRetime(originals, at)
	for i := range result {
		packet := result[i].Packet
		eth := *packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		tcp := *packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		if tcp.SrcPort == layers.TCPPort(serverPort) {
			tcp.DstPort += 100
		} else {
			tcp.SrcPort += 100
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		wire := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(wire, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(tcp.Payload)))
		clone := gopacket.NewPacket(wire.Bytes(), result[i].LinkType, gopacket.Default)
		clone.Metadata().CaptureInfo = packet.Metadata().CaptureInfo
		result[i].Packet = clone
	}
	return result
}

func reconnectAssertOriginals(t *testing.T, got []*data.CapturedPacket, originals []capture.PacketInfo, indexes []int, id string) {
	t.Helper()
	require.Len(t, got, len(indexes))
	for i, index := range indexes {
		require.Equal(t, originals[index].Packet.Data(), got[i].Data)
		require.Equal(t, originals[index].Packet.Metadata().Timestamp.UnixNano(), got[i].TimestampNs)
		require.Equal(t, []string{id}, got[i].MatchedFilterIds)
	}
}

func reconnectSettleNative(t *testing.T, f *nativeReconnectFixture, finish func(context.Context) error, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, finish(ctx))
	forwarder := f.h.connectionManager.GetForwardingManager()
	require.NotNil(t, forwarder)
	forwarder.SendBatch()
	require.NoError(t, forwarder.WaitDelivery(ctx))
	require.EqualValues(t, want, f.h.statsCollector.ToProto(0).PacketsForwarded, "only completed current-lifetime originals may be handed off")
}

func TestNativeTLSActualReconnectPreservesSegmentedHello(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "same capture", true: "new capture"}[restart], func(t *testing.T) {
			var calls atomic.Int32
			var owner *reconnectTLSProcessor
			factory := func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
				calls.Add(1)
				p, err := tlscapture.NewPacketProcessor(ctx, h, tlscapture.PacketProcessorConfig{Ports: []uint16{18443}, MaxBytes: 64 << 20, MaxSessions: 100, MaxApplicationBytes: 1 << 20, MaxAge: 5 * time.Minute})
				if err != nil {
					return CaptureProtocolPass{}, err
				}
				owner = &reconnectTLSProcessor{p, make(chan struct{}, 64)}
				return CaptureProtocolPass{Processor: owner, Close: func() error { p.Close(); return nil }}, nil
			}
			f := startNativeReconnect(t, Config{SupportedFilterTypes: []string{"bpf", "ip_address", "tls_sni"}}, []*management.Filter{nativeTLSRule("sni", "selected.test")}, factory)
			initial := owner
			hello := selectorECHHello("selected.test")
			originals := nativeTLSOriginals(t, hello[:7], hello[7:])
			f.send(originals[:2]...)
			reconnectProcessed(t, owner.processed, 2)
			require.Equal(t, 1, owner.Stats().ActiveSessions)
			require.Positive(t, owner.Stats().RetainedPackets)
			f.reconnect()
			require.Same(t, initial, f.h.packetProcessor)
			require.EqualValues(t, 1, calls.Load())
			expected := originals
			if restart {
				boundary := f.restartCapture()
				stale := reconnectRetime(originals[2:], boundary.Add(time.Millisecond))
				f.send(stale...)
				reconnectProcessed(t, owner.processed, len(stale))
				expected = reconnectFreshFlow(t, originals, 18443, boundary.Add(time.Second))
				f.send(expected...)
				reconnectProcessed(t, owner.processed, len(expected))
			} else {
				f.send(originals[2:]...)
				reconnectProcessed(t, owner.processed, len(originals)-2)
			}
			reconnectSettleNative(t, f, owner.FinishCapture, 2)
			reconnectAssertOriginals(t, f.receive(2), expected, []int{1, 2}, "sni")
			require.Zero(t, owner.Stats().RetainedBytes)
			require.EqualValues(t, 1, calls.Load())
		})
	}
}

func TestNativeMailActualReconnectPreservesSegmentedTransaction(t *testing.T) {
	for _, protocol := range []string{"SMTP", "POP3", "IMAP"} {
		for _, restart := range []bool{false, true} {
			t.Run(protocol+"/"+map[bool]string{false: "same capture", true: "new capture"}[restart], func(t *testing.T) {
				var originals []capture.PacketInfo
				var split int
				var indexes []int
				var port uint16
				switch protocol {
				case "SMTP":
					originals = pop3NativeOriginals(t, []pop3NativePart{{syn: true}, {server: true, syn: true}, {server: true, text: "220 ready\r\n"}, {text: "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n"}, {server: true, text: "250 sender\r\n250 recipient\r\n354 continue\r\n"}, {text: "Subject: selected-smtp\r\n\r\nfirst"}, {text: "last\r\n.\r\n"}, {server: true, text: "250 accepted\r\n"}, {fin: true}, {server: true, fin: true}}, 25)
					split, indexes, port = 6, []int{3, 4, 5, 6, 7}, 25
				case "POP3":
					originals = pop3NativeExchange(t)
					split, indexes, port = 7, []int{5, 6, 7}, 110
				case "IMAP":
					originals = imapNativeFetch(t, "OK")
					split, indexes, port = 7, []int{5, 6, 7}, 143
				}
				var calls atomic.Int32
				var owner *reconnectMailProcessor
				factory := func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
					calls.Add(1)
					p, err := email.NewNativeMailPacketProcessorChecked(ctx, h, nil, email.SMTPStreamFactoryConfig{CaptureBody: true}, email.NativeMailProtocols{SMTP: []uint16{25}, POP3: []uint16{110}, IMAP: []uint16{143}})
					if err != nil {
						return CaptureProtocolPass{}, err
					}
					owner = &reconnectMailProcessor{p, make(chan struct{}, 64)}
					return CaptureProtocolPass{Processor: owner, Close: func() error { p.Close(); return nil }}, nil
				}
				f := startNativeReconnect(t, Config{SupportedFilterTypes: []string{"bpf", "ip_address", "email_subject"}}, []*management.Filter{nativeSharedSubjectRule("subject", "selected*")}, factory)
				initial := owner
				f.send(originals[:split]...)
				reconnectProcessed(t, owner.processed, split)
				require.Eventually(t, func() bool { return owner.GetBufferStats().TotalPackets > 0 }, 5*time.Second, time.Millisecond, "real native reader must retain the unfinished transaction")
				f.reconnect()
				require.Same(t, initial, f.h.packetProcessor)
				require.EqualValues(t, 1, calls.Load())
				expected := originals
				if restart {
					boundary := f.restartCapture()
					stale := reconnectRetime(originals[split:], boundary.Add(time.Millisecond))
					f.send(stale...)
					reconnectProcessed(t, owner.processed, len(stale))
					expected = reconnectFreshFlow(t, originals, port, boundary.Add(time.Second))
					f.send(expected...)
					reconnectProcessed(t, owner.processed, len(expected))
				} else {
					f.send(originals[split:]...)
					reconnectProcessed(t, owner.processed, len(originals)-split)
				}
				reconnectSettleNative(t, f, owner.FinishCapture, len(indexes))
				reconnectAssertOriginals(t, f.receive(len(indexes)), expected, indexes, "subject")
				require.Zero(t, owner.GetBufferStats().RetainedBytes)
				require.EqualValues(t, 1, calls.Load())
			})
		}
	}
}
