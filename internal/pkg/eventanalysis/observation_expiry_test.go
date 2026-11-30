package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func observationExpiryRuntime(t *testing.T) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	return observationExpiryRuntimeWithTimeout(t, time.Second)
}

func observationExpiryRuntimeWithTimeout(t *testing.T, timeout time.Duration) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("node")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, dispatcher.Register(sink))
	runtime, err := New(Config{Dispatcher: dispatcher, Flow: flowid.Config{MaxEntries: 32, IdleTimeout: timeout}, Connections: conntrack.Config{MaxFlows: 32, IdleTimeout: timeout, HalfOpenTimeout: timeout}})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	return runtime, dispatcher, sink
}

func observationExpiryPacket(t *testing.T, port uint16, at time.Time) capture.PacketInfo {
	t.Helper()
	packet := gopacket.NewPacket(udpPacket(t, port, 9999), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data()), Length: len(packet.Data())}
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet}
}

func observationExpiryConnections(t *testing.T, dispatcher *events.Dispatcher, sink *memorySink, port uint16) []events.ConnEvent {
	t.Helper()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var connections []events.ConnEvent
	for _, event := range sink.events {
		if connection, ok := event.(events.ConnEvent); ok && connection.Envelope().Flow.SourcePort == port {
			connections = append(connections, connection)
		}
	}
	return connections
}

func TestObservationExpirySeparatesConnectionsBeforeEachRecord(t *testing.T) {
	for _, path := range []string{"captured batch", "captured calls", "packet", "envelopes", "replay envelopes"} {
		t.Run(path, func(t *testing.T) {
			runtime, dispatcher, sink := observationExpiryRuntime(t)
			at := time.Unix(5000, 0)
			original := observationExpiryPacket(t, 40000, at)
			progress := observationExpiryPacket(t, 41000, at.Add(time.Second))
			backward := observationExpiryPacket(t, 40000, at.Add(time.Nanosecond))
			source := Source{NodeID: "node", CaptureSource: "capture"}
			observe := func(packets []capture.PacketInfo) {
				switch path {
				case "captured batch", "captured calls":
					wire := make([]*data.CapturedPacket, len(packets))
					for i, packet := range packets {
						wire[i] = dnsReassemblyCaptured(packet, "udp")
					}
					if path == "captured calls" {
						for _, packet := range wire {
							require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet}))
						}
					} else {
						require.NoError(t, runtime.ObserveCaptured(source, wire))
					}
				case "packet":
					for _, packet := range packets {
						require.NoError(t, runtime.ObservePacket(source, packet))
					}
				default:
					kind := pipeline.SourceLiveCapture
					if path == "replay envelopes" {
						kind = pipeline.SourcePCAPReplay
					}
					envelopes := make([]*pipeline.PacketEnvelope, len(packets))
					for i, packet := range packets {
						envelopes[i] = captureadapter.FromPacketInfo(packet, kind)
					}
					require.NoError(t, runtime.ObserveEnvelopes(source, envelopes))
				}
			}
			observe([]capture.PacketInfo{original})
			observe([]capture.PacketInfo{progress, backward})
			// The original owner is already retired, before EOF and before the late
			// observation can borrow its counters, service/history, or identity.
			connections := observationExpiryConnections(t, dispatcher, sink, 40000)
			require.NotEmpty(t, connections)
			require.EqualValues(t, 1, connections[0].OriginPackets)
			require.EqualValues(t, 7, connections[0].OriginBytes)
			require.EqualValues(t, 35, connections[0].OriginIPBytes)
			require.True(t, at.Equal(connections[0].Envelope().Timestamp))
			runtime.EOF()
			connections = observationExpiryConnections(t, dispatcher, sink, 40000)
			require.Len(t, connections, 2)
			require.NotEqual(t, connections[0].Envelope().UID, connections[1].Envelope().UID)
			for _, connection := range connections {
				require.EqualValues(t, 1, connection.OriginPackets)
				require.EqualValues(t, 7, connection.OriginBytes)
				require.Zero(t, connection.Duration)
			}
			require.True(t, backward.Packet.Metadata().Timestamp.Equal(connections[1].Envelope().Timestamp))
		})
	}
}

func TestObservationExpiryInvalidFutureDoesNotAdvanceOrRetire(t *testing.T) {
	for _, path := range []string{"captured", "packet", "envelope"} {
		t.Run(path, func(t *testing.T) {
			runtime, _, _ := observationExpiryRuntime(t)
			at := time.Unix(6000, 0)
			require.NoError(t, runtime.ObservePacket(Source{NodeID: "node"}, observationExpiryPacket(t, 40000, at)))
			identityBefore := runtime.identity.Stats()
			connectionsBefore := runtime.connections.Stats()
			// Both addresses parse, but the mixed family tuple fails Normalize. It
			// cannot use its future time (or native supplied progress) to expire state.
			invalid := packet(at.Add(time.Hour))
			invalid.Metadata.DstIp = "2001:db8::1"
			switch path {
			case "captured":
				require.Error(t, runtime.ObserveCaptured(Source{NodeID: "node"}, []*data.CapturedPacket{invalid}))
			case "packet":
				raw := []byte{0x45} // Malformed IPv4 cannot become valid clock progress.
				malformed := gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Default)
				malformed.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at.Add(time.Hour), CaptureLength: len(raw), Length: len(raw)}
				require.Error(t, runtime.ObservePacket(Source{NodeID: "node"}, capture.PacketInfo{Packet: malformed, LinkType: layers.LinkTypeRaw, ObservationTime: at.Add(2 * time.Hour), ObservationTimeKnown: true}))
			case "envelope":
				envelope := &pipeline.PacketEnvelope{Data: []byte{0x45}, LinkType: layers.LinkTypeRaw, CaptureLength: 1, OriginalLength: 1, CaptureTime: at.Add(time.Hour), Metadata: &pipeline.Metadata{SourceIP: invalid.Metadata.SrcIp, DestinationIP: invalid.Metadata.DstIp, Transport: "udp"}, Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationTimeKnown: true, ObservationTime: at.Add(2 * time.Hour)}}
				require.Error(t, runtime.ObserveEnvelopes(Source{NodeID: "node"}, []*pipeline.PacketEnvelope{envelope}))
			}
			require.True(t, at.Equal(runtime.watermark))
			require.True(t, at.Equal(runtime.expiryWatermark))
			require.Equal(t, identityBefore, runtime.identity.Stats())
			require.Equal(t, connectionsBefore, runtime.connections.Stats())
		})
	}
}

func TestObservationExpiryWatcherRetiresIdentityWithoutPromotingCaptureOrder(t *testing.T) {
	runtime, dispatcher, sink := observationExpiryRuntime(t)
	at, local := time.Unix(7000, 0), time.Unix(90000, 0)
	runtime.cfg.LiveExpiry = true
	runtime.cfg.Now = func() time.Time { return local }
	source := Source{NodeID: "node"}
	require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
	runtime.expireIdle(local.Add(time.Second))
	require.Zero(t, runtime.identity.Stats().Size, "idle expiry must release the selected identity before another lookup")
	require.True(t, at.Equal(runtime.watermark), "watcher progress is not captured evidence ordering")
	late := at.Add(time.Second / 2)
	require.NoError(t, runtime.ObserveCaptured(source, []*data.CapturedPacket{packet(late)}))
	runtime.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var dns []events.DNSEvent
	for _, event := range sink.events {
		if event, ok := event.(events.DNSEvent); ok {
			dns = append(dns, event)
		}
	}
	require.Len(t, dns, 2)
	require.NotEqual(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
	require.True(t, late.Equal(dns[1].Envelope().Timestamp))
}

func TestObservationExpiryInvalidFlowFutureDoesNotAgeAnotherRecordInBatch(t *testing.T) {
	runtime, dispatcher, sink := observationExpiryRuntime(t)
	at := time.Unix(8000, 0)
	first := dnsReassemblyCaptured(observationExpiryPacket(t, 40000, at), "udp")
	valid := dnsReassemblyCaptured(observationExpiryPacket(t, 40000, at.Add(time.Nanosecond)), "udp")
	invalid := packet(at.Add(time.Hour))
	invalid.Metadata.DstIp = "2001:db8::1"
	require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "node"}, []*data.CapturedPacket{first}))
	accepted, err := runtime.ObserveCapturedAccepted(Source{NodeID: "node"}, []*data.CapturedPacket{invalid, valid})
	require.Error(t, err)
	require.Equal(t, []bool{false, true}, accepted)
	require.True(t, at.Add(time.Nanosecond).Equal(runtime.watermark))
	require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 40000))
	runtime.EOF()
	connections := observationExpiryConnections(t, dispatcher, sink, 40000)
	require.Len(t, connections, 1)
	require.EqualValues(t, 2, connections[0].OriginPackets)
	require.EqualValues(t, 14, connections[0].OriginBytes)
	require.True(t, at.Equal(connections[0].Envelope().Timestamp))
}

func TestObservationExpiryConnectionsHonorInclusiveDeadline(t *testing.T) {
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		t.Run(delta.String(), func(t *testing.T) {
			runtime, dispatcher, sink := observationExpiryRuntime(t)
			at := time.Unix(10000, 0)
			first := observationExpiryPacket(t, 40000, at)
			next := observationExpiryPacket(t, 40000, at.Add(time.Second+delta))
			require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "node"}, []*data.CapturedPacket{dnsReassemblyCaptured(first, "udp"), dnsReassemblyCaptured(next, "udp")}))
			expired := observationExpiryConnections(t, dispatcher, sink, 40000)
			if delta < 0 {
				require.Empty(t, expired)
			} else {
				require.Len(t, expired, 1)
				require.EqualValues(t, 1, expired[0].OriginPackets)
			}
			runtime.EOF()
			connections := observationExpiryConnections(t, dispatcher, sink, 40000)
			if delta < 0 {
				require.Len(t, connections, 1)
				require.EqualValues(t, 2, connections[0].OriginPackets)
			} else {
				require.Len(t, connections, 2)
				require.NotEqual(t, connections[0].Envelope().UID, connections[1].Envelope().UID)
			}
		})
	}
}

func TestObservationExpiryValidNonIPRecordRetiresButLiveLeavesReplay(t *testing.T) {
	runtime, dispatcher, sink := observationExpiryRuntime(t)
	at := time.Unix(11000, 0)
	replay := observationExpiryPacket(t, 40000, time.Time{})
	replay.SourcePath = "paused.pcapng"
	require.NoError(t, runtime.ObservePacket(Source{NodeID: "node"}, replay))
	require.NoError(t, runtime.ObservePacket(Source{NodeID: "node"}, observationExpiryPacket(t, 40000, at)))
	// Unknown EtherType is valid opaque capture progress, despite having no flow.
	raw := make([]byte, 15)
	raw[12], raw[13] = 0x88, 0xb5
	progress := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
	progress.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at.Add(time.Second), CaptureLength: len(raw), Length: len(raw)}
	require.NoError(t, runtime.ObservePacket(Source{NodeID: "node"}, capture.PacketInfo{Packet: progress, LinkType: layers.LinkTypeEthernet}))
	require.Equal(t, 1, runtime.connections.Stats().Depth)
	connections := observationExpiryConnections(t, dispatcher, sink, 40000)
	require.Len(t, connections, 1)
	require.True(t, at.Equal(connections[0].Envelope().Timestamp))
	runtime.EOFDomain(clockdomain.Replay)
	connections = observationExpiryConnections(t, dispatcher, sink, 40000)
	require.Len(t, connections, 2)
	require.True(t, connections[1].Envelope().Timestamp.IsZero())
	require.NotEqual(t, connections[0].Envelope().UID, connections[1].Envelope().UID)
}
