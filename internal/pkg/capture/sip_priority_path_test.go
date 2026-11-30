package capture

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func sipPriorityVLANFrame(t *testing.T, info PacketInfo, vlans ...uint16) []byte {
	t.Helper()
	header := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 8, 0}
	return espCacheVLAN(t, append(header, info.Packet.Data()...), vlans...)
}

func TestSIPPriorityQueueSeparatesCapturePaths(t *testing.T) {
	type source struct {
		name  string
		index int
		vlans []uint16
		vni   uint32
	}
	for _, tc := range []struct {
		name   string
		a, b   source
		domain bool
	}{
		{"live-interface", source{name: "eth0"}, source{name: "eth1"}, false},
		{"live-index", source{name: "any", index: 1}, source{name: "any", index: 2}, false},
		{"vlan-order", source{vlans: []uint16{3, 4}}, source{vlans: []uint16{4, 3}}, true},
		{"tunnel", source{vni: 7}, source{vni: 8}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := func(path source, reverse bool, payload string) PacketInfo {
				info := orderedTCPPacket(t, reverse, 1, "ack", payload)
				raw := sipPriorityVLANFrame(t, info, path.vlans...)
				if path.vni != 0 {
					raw = espCacheVXLAN(t, raw, path.vni, "198.51.100.1")
				}
				info.Packet = gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
				if path.vni != 0 {
					var ok bool
					info.Packet, ok = decapsulateVXLAN(info.Packet)
					require.True(t, ok)
				}
				info.Interface = path.name
				info.Packet.Metadata().InterfaceIndex = path.index
				if tc.domain {
					var err error
					info.ObservationScope, err = observationscope.New(observationscope.Facts{ObservationDomainKnown: true})
					require.NoError(t, err)
				}
				return info
			}
			const invite = "INVITE sip:a@example.test SIP/2.0\r\n"
			pb := newDeterministicPacketBuffer(8, 8, nil)
			require.True(t, pb.Send(packet(tc.a, false, invite)))
			require.True(t, pb.Send(packet(tc.b, true, "other body")))
			require.True(t, pb.Send(packet(tc.a, true, "same body")))
			require.Len(t, pb.sipCh, 2)
			require.Len(t, pb.ch, 1)
			require.Zero(t, pb.SIPOrdered())

			pb = newDeterministicPacketBuffer(8, 8, nil)
			require.True(t, pb.Send(packet(tc.a, false, "first body")))
			require.True(t, pb.Send(packet(tc.b, true, invite)))
			require.True(t, pb.Send(packet(tc.a, true, invite)))
			require.Len(t, pb.sipCh, 1)
			require.EqualValues(t, 1, pb.SIPOrdered())
		})
	}
}

func TestSIPPriorityContradictoryFactsArePacketLocal(t *testing.T) {
	for _, change := range []string{"source", "encapsulation", "index"} {
		t.Run(change, func(t *testing.T) {
			first := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
			first.ObservationScope = espCacheTestScope(t, nil)
			next := orderedTCPPacket(t, true, 2, "ack", "body")
			next.ObservationScope = first.ObservationScope
			switch change {
			case "source":
				StampObservationScope(first.Packet, espCacheTestScope(t, func(f *observationscope.Facts) { f.NodeID = "other" }))
			case "encapsulation":
				vlan, err := observationscope.NewVLANLayer(0x8100, 1)
				require.NoError(t, err)
				first.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}})
				require.NoError(t, err)
			case "index":
				first.Packet.Metadata().InterfaceIndex = 8
			}
			pb := newDeterministicPacketBuffer(4, 4, nil)
			require.True(t, pb.Send(first))
			require.True(t, pb.Send(next))
			require.Len(t, pb.sipCh, 1)
			stats, active := pb.GetSIPFlowClassifierStats()
			require.Zero(t, active)
			require.Zero(t, stats.Promotions)
		})
	}
}

func TestSIPPriorityIsolatesVLANsDuringFileCapture(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "sip.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, vlan := range []uint16{3, 4, 3} {
		payload := "continuation"
		if i == 0 {
			payload = "INVITE sip:a@example.test SIP/2.0\r\n"
		}
		raw := sipPriorityVLANFrame(t, orderedTCPPacket(t, i != 0, uint32(i+1), "ack", payload), vlan)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(50, int64(i)*1000), Length: len(raw), CaptureLength: len(raw)}, raw))
	}
	_, err = file.Seek(0, 0)
	require.NoError(t, err)
	pb := NewPacketBuffer(t.Context(), 8)
	defer pb.Close()
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}, "", pb, func(_ []layers.LinkType, err error) { startup = err })
	require.NoError(t, startup)
	pb.CloseInputs()
	count := 0
	for range pb.Receive() {
		count++
	}
	require.Equal(t, 3, count)
	require.EqualValues(t, 2, pb.GetSIPClassified())
}

func TestSIPPriorityExternalReplayPreservesTunnelPaths(t *testing.T) {
	const invite = "INVITE sip:a@example.test SIP/2.0\r\n"
	path := filepath.Join(t.TempDir(), "tunnels.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	// The last physical record sorts first. All analysis views use the same
	// bidirectional TCP tuple and inner VLAN; only their removed VNIs differ.
	for _, record := range []struct {
		at      int64
		vni     uint32
		reverse bool
		payload string
	}{{2, 8, true, "other continuation"}, {3, 7, true, "same continuation"}, {4, 8, true, invite}, {1, 7, false, invite}} {
		inner := sipPriorityVLANFrame(t, orderedTCPPacket(t, record.reverse, 1, "ack", record.payload), 3)
		raw := espCacheVXLAN(t, inner, record.vni, "198.51.100.1")
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(record.at, 0), Length: len(raw), CaptureLength: len(raw)}, raw))
	}
	require.NoError(t, file.Close())
	stream, err := PrepareOfflineLocatorStream(t.Context(), offlineTestDevices(t, path), "", sortTestStorage(t, 8<<20), nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.Close()) }()
	require.Equal(t, "external", stream.Ordering())
	var restored []PacketInfo
	require.NoError(t, stream.Replay(t.Context(), func(_ context.Context, packets <-chan PacketInfo) error {
		for info := range packets {
			restored = append(restored, info)
		}
		return nil
	}))
	require.Len(t, restored, 4)
	pb := newDeterministicPacketBuffer(8, 8, nil)
	for _, info := range restored {
		require.NotNil(t, info.OriginalRecord())
		require.False(t, HasPacketEncapsulationStamp(info.Packet))
		require.True(t, pb.Send(info))
	}
	require.EqualValues(t, 3, pb.GetSIPClassified())
	require.EqualValues(t, 1, pb.SIPOrdered(), "only VNI 8's later INVITE follows its queued regular segment")
	require.Len(t, pb.sipCh, 2)
	require.Equal(t, restored[0].SourceSequence, (<-pb.sipCh).SourceSequence)
	require.Equal(t, restored[2].SourceSequence, (<-pb.sipCh).SourceSequence)
	// Unverifiable bytes can still qualify individually without supplying a
	// promotion or a regular predecessor for subsequent segments.
	for _, damage := range []string{"missing original", "wrong original", "wrong stamp", "wrong recipe", "conflicting originals"} {
		t.Run(damage, func(t *testing.T) {
			start := restored[0]
			start.Packet = gopacket.NewPacket(start.Packet.Data(), start.LinkType, gopacket.Default)
			provenance := *start.Provenance
			start.Provenance = &provenance
			switch damage {
			case "missing original":
				start.Original = nil
			case "wrong original":
				start.Original = restored[1].Original
			case "conflicting originals":
				StampOriginalRecord(start.Packet, restored[1].Original)
			case "wrong stamp":
				empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
				require.NoError(t, err)
				stampESPEncapsulation(start.Packet, empty, 0)
			case "wrong recipe":
				provenance.ViewRecipe = &packetview.Recipe{Version: packetview.Version}
			}
			pb := newDeterministicPacketBuffer(4, 4, nil)
			require.True(t, pb.Send(start))
			require.True(t, pb.Send(restored[2]))
			stats, active := pb.GetSIPFlowClassifierStats()
			require.Zero(t, active)
			require.Zero(t, stats.Promotions)
			require.Len(t, pb.sipCh, 1)
		})
	}
}
