package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func preusePacketAt(t *testing.T, original capture.PacketInfo, at time.Time) capture.PacketInfo {
	t.Helper()
	ip := original.Packet.NetworkLayer().(*layers.IPv4)
	udp := original.Packet.TransportLayer().(*layers.UDP)
	info, err := eventfixture.NetworkDatagram(ip.SrcIP.String(), ip.DstIP.String(), uint16(udp.SrcPort), uint16(udp.DstPort), udp.Payload, at)
	require.NoError(t, err)
	return info
}

func preuseUnrelatedPacket(t *testing.T, at time.Time) capture.PacketInfo {
	t.Helper()
	info, err := eventfixture.NetworkDatagram("192.0.2.100", "192.0.2.101", 45000, 45001, []byte{1, 2, 3}, at)
	require.NoError(t, err)
	return info
}

// All paths consume serialized valid packets. In particular, transported
// metadata is derived from those bytes, rather than supplying association state.
func observePreusePackets(t *testing.T, r *Runtime, path string, source Source, packets ...capture.PacketInfo) {
	t.Helper()
	switch path {
	case "captured_batch":
		batch := make([]*data.CapturedPacket, 0, len(packets))
		for _, info := range packets {
			ci := info.Packet.Metadata().CaptureInfo
			batch = append(batch, &data.CapturedPacket{Data: info.Packet.Data(), TimestampNs: ci.Timestamp.UnixNano(), LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceName: info.Interface, Metadata: protocolmeta.Enrich(info.Packet, nil, false)})
		}
		require.NoError(t, r.ObserveCaptured(source, batch))
	case "native":
		for _, info := range packets {
			require.False(t, info.ObservationTimeKnown)
			require.NoError(t, r.ObservePacket(source, info))
		}
	case "envelope_batch":
		batch := make([]*pipeline.PacketEnvelope, 0, len(packets))
		for _, info := range packets {
			batch = append(batch, captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture))
		}
		require.NoError(t, r.ObserveEnvelopes(source, batch))
	default:
		t.Fatalf("unknown test path %s", path)
	}
}

func TestNetworkAssociationsExpireBeforeEachValidRecord(t *testing.T) {
	fixtures, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	base := time.Unix(1000, 0).UTC()
	for _, path := range []string{"captured_batch", "native", "envelope_batch"} {
		for _, protocol := range []struct {
			name              string
			request, response int
		}{{"dhcp", 0, 1}, {"ntp", 3, 4}} {
			for _, progress := range []time.Duration{0, 10 * time.Second, 100 * time.Second} {
				t.Run(path+"/"+protocol.name+"/"+progress.String(), func(t *testing.T) {
					r, d, sink := testRuntime(t, 64)
					t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
					r.cfg.Policy.DHCP.Timeout = 10 * time.Second
					r.cfg.Policy.NTP.Timeout = 10 * time.Second
					// A maintenance interval must not define the validity of a
					// pending request immediately before a reply is interpreted.
					r.cfg.ExpiryInterval = time.Hour
					if path == "envelope_batch" {
						// Tap's elapsed flow clock must not replace the wire
						// ordering used for DHCP and NTP associations.
						r.cfg.NativeLiveTCPRetention = true
						r.cfg.LiveExpiryNow = func() time.Time { return base }
					}
					require.NoError(t, r.Reset())
					packets := []capture.PacketInfo{preusePacketAt(t, fixtures[protocol.request], base)}
					if progress != 0 {
						packets = append(packets, preuseUnrelatedPacket(t, base.Add(progress)))
					}
					packets = append(packets, preusePacketAt(t, fixtures[protocol.response], base.Add(time.Second)))
					observePreusePackets(t, r, path, Source{NodeID: "edge", CaptureSource: "valid-udp", CaptureEpoch: "one"}, packets...)
					require.NoError(t, d.Flush(context.Background()))
					sink.mu.Lock()
					defer sink.mu.Unlock()
					var replies []events.Event
					for _, ev := range sink.events {
						if dhcp, ok := ev.(events.DHCPEvent); ok && dhcp.MessageType == 2 {
							replies = append(replies, ev)
						}
						if ntp, ok := ev.(events.NTPEvent); ok && ntp.Mode == 4 {
							replies = append(replies, ev)
						}
					}
					require.Len(t, replies, 1)
					require.True(t, base.Add(time.Second).Equal(replies[0].Envelope().Timestamp), "expiry must not replace the physical reply time")
					var association events.AssociationStatus
					var id string
					switch reply := replies[0].(type) {
					case events.DHCPEvent:
						association, id = reply.Association, reply.AssociationID
					case events.NTPEvent:
						association, id = reply.Association, reply.AssociationID
					}
					if progress == 0 {
						require.Equal(t, events.AssociationUnique, association)
						require.NotEmpty(t, id)
					} else {
						require.NotEqual(t, events.AssociationUnique, association)
						require.Empty(t, id)
					}
				})
			}
		}
	}
}

func TestNetworkPreuseExpiryClockDomainsRemainIndependent(t *testing.T) {
	fixtures, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	base := time.Unix(1000, 0).UTC()
	for _, path := range []string{"native", "envelope_batch"} {
		for _, protocol := range []struct {
			name              string
			request, response int
		}{{"dhcp", 0, 1}, {"ntp", 3, 4}} {
			t.Run(path+"/"+protocol.name, func(t *testing.T) {
				r, d, sink := testRuntime(t, 64)
				t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
				r.cfg.Policy.DHCP.Timeout = 10 * time.Second
				r.cfg.Policy.NTP.Timeout = 10 * time.Second
				r.cfg.ExpiryInterval = time.Hour
				require.NoError(t, r.Reset())
				source := Source{NodeID: "edge", CaptureSource: "domain-fixture", CaptureEpoch: "one"}
				observePreusePackets(t, r, path, source, preusePacketAt(t, fixtures[protocol.request], base))
				// Replay progress cannot expire the paused live request, even
				// though the replay record has a much later physical time.
				progress := preuseUnrelatedPacket(t, base.Add(100*time.Second))
				progress.SourcePath = "independent-replay.pcapng"
				if path == "native" {
					require.NoError(t, r.ObservePacket(source, progress))
				} else {
					envelope := captureadapter.FromPacketInfo(progress, pipeline.SourcePCAPReplay)
					require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{envelope}))
				}
				observePreusePackets(t, r, path, source, preusePacketAt(t, fixtures[protocol.response], base.Add(time.Second)))
				require.NoError(t, d.Flush(context.Background()))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				replies := 0
				for _, ev := range sink.events {
					switch reply := ev.(type) {
					case events.DHCPEvent:
						if reply.MessageType == 2 {
							replies++
							require.Equal(t, events.AssociationUnique, reply.Association)
							require.True(t, base.Add(time.Second).Equal(reply.Envelope().Timestamp))
						}
					case events.NTPEvent:
						if reply.Mode == 4 {
							replies++
							require.Equal(t, events.AssociationUnique, reply.Association)
							require.True(t, base.Add(time.Second).Equal(reply.Envelope().Timestamp))
						}
					}
				}
				require.Equal(t, 1, replies)
			})
		}
	}
}
