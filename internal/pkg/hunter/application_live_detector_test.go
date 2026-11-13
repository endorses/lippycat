//go:build hunter || tap || all

package hunter

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

const liveDetectorSIP = "INVITE sip:alice@example.test SIP/2.0\r\nVia: SIP/2.0/TCP a\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

func TestNativeLiveSelectorSeparatesPhysicalDetectionState(t *testing.T) {
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	vxlan, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:4000"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
	require.NoError(t, err)
	otherVXLAN, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:4000"), netip.MustParseAddrPort("192.0.2.2:4789"), 8)
	require.NoError(t, err)
	esp, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 7)
	require.NoError(t, err)
	otherESP, err := observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 8)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(*observationscope.Facts)
	}{
		{"same physical source", func(*observationscope.Facts) {}},
		{"interface despite known domain", func(f *observationscope.Facts) { f.InterfaceName = "eth1" }},
		{"interface index", func(f *observationscope.Facts) { f.InterfaceIndex++ }},
		{"unknown interface index", func(f *observationscope.Facts) { f.InterfaceIndexKnown = false }},
		{"node", func(f *observationscope.Facts) { f.NodeID = "other" }},
		{"session", func(f *observationscope.Facts) { f.ProducerSessionID = "other" }},
		{"epoch", func(f *observationscope.Facts) { f.CaptureEpoch = "other" }},
		{"unknown domain", func(f *observationscope.Facts) { f.ObservationDomainKnown = false }},
		{"VLAN", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{vlan} }},
		{"VXLAN", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{vxlan} }},
		{"VXLAN VNI", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{otherVXLAN} }},
		{"ESP", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{esp} }},
		{"ESP SPI", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{otherESP} }},
		{"ordered encapsulation", func(f *observationscope.Facts) { f.Layers = []observationscope.Layer{vlan, vxlan} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(500, 0)
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(func() time.Time { return now }))
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			facts := observationscope.Facts{NodeID: "node", ProducerSessionID: "session", CaptureEpoch: "activation", InterfaceName: "eth0", InterfaceIndexKnown: true, ObservationDomainKnown: true, IPVersion: 4, EncapsulationKnown: true}
			switch tc.name {
			case "VXLAN VNI":
				facts.Layers = []observationscope.Layer{vxlan}
			case "ESP SPI":
				facts.Layers = []observationscope.Layer{esp}
			case "ordered encapsulation":
				facts.Layers = []observationscope.Layer{vxlan, vlan}
			}
			a, err := observationscope.New(facts)
			require.NoError(t, err)
			tc.change(&facts)
			b, err := observationscope.New(facts)
			require.NoError(t, err)
			first := selectorTLSPacket(t, selectorClientHello(nil))
			second := selectorTLSPacket(t, []byte(liveDetectorSIP))
			first.Metadata().Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
			second.Metadata().Timestamp = time.Time{}
			capture.StampObservationScope(first, a)
			capture.StampObservationScope(second, b)
			require.False(t, af.MatchPacket(first))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			matched, ids, proof := af.MatchPacketWithSelectionProof(second)
			require.Equal(t, tc.name != "same physical source", matched)
			require.Equal(t, now, af.detector.ObservationClock().Now(), "live expiry never follows packet timestamps")
			require.Equal(t, a, capture.PacketObservationScope(first))
			require.Equal(t, b, capture.PacketObservationScope(second))
			if matched {
				require.Equal(t, []string{"alice"}, ids)
				current, currentIDs := af.CurrentSelection(proof)
				require.True(t, current)
				require.Equal(t, ids, currentIDs)
			}
		})
	}
}

func TestNativeLiveSelectorUsesCheckedVLANBytesWithoutChangingStamp(t *testing.T) {
	for _, vlan := range []uint16{7, 8} {
		t.Run(fmt.Sprintf("vlan-%d", vlan), func(t *testing.T) {
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(nil))
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			scope, err := observationscope.New(observationscope.Facts{InterfaceName: "eth0", CaptureEpoch: "activation", IPVersion: 4})
			require.NoError(t, err)
			first := liveDetectorVLANPacket(t, 7, selectorClientHello(nil))
			second := liveDetectorVLANPacket(t, vlan, []byte(liveDetectorSIP))
			capture.StampObservationScope(first, scope)
			capture.StampObservationScope(second, scope)
			require.False(t, af.MatchPacket(first))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			require.Equal(t, vlan != 7, af.MatchPacket(second))
			require.Equal(t, scope, capture.PacketObservationScope(first))
			require.Equal(t, scope, capture.PacketObservationScope(second))
			_, known := capture.PacketObservationScope(second).Encapsulation()
			require.False(t, known, "checked private detection projection does not rewrite source facts")
		})
	}
}

func liveDetectorVLANPacket(t *testing.T, vlan uint16, payload []byte) gopacket.Packet {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeDot1Q}
	tag := &layers.Dot1Q{VLANIdentifier: vlan, Type: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, ACK: true, PSH: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, tag, ip, tcp, gopacket.Payload(payload)))
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// The file reader is only a fixture producer here: it invokes the same capture
// normalizer that strips VXLAN for native live input. Replace its source stamp
// with one live activation while retaining the normalizer-owned tunnel prefix.
func TestNativeLiveSelectorUsesStrippedVXLANPrefix(t *testing.T) {
	for _, vni := range []uint32{7, 8} {
		t.Run(fmt.Sprintf("vni-%d", vni), func(t *testing.T) {
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(nil))
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			frames := [][]byte{liveDetectorVXLANFrame(t, 7, selectorClientHello(nil)), liveDetectorVXLANFrame(t, vni, []byte(liveDetectorSIP))}
			path := filepath.Join(t.TempDir(), "tunnels.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for i, raw := range frames {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(raw), Length: len(raw)}, raw))
			}
			require.NoError(t, file.Close())
			var packets []gopacket.Packet
			require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{}, func(_ context.Context, input <-chan capture.PacketInfo) error {
				for info := range input {
					packets = append(packets, info.Packet)
				}
				return nil
			}))
			require.Len(t, packets, 2)
			scope, err := observationscope.New(observationscope.Facts{InterfaceName: "eth0", CaptureEpoch: "activation", IPVersion: 4, EncapsulationKnown: true})
			require.NoError(t, err)
			for _, packet := range packets {
				require.NotNil(t, packet.Layer(layers.LayerTypeTCP))
				capture.StampObservationScope(packet, scope)
				checked, known := capture.PacketEncapsulationScope(packet)
				require.True(t, known)
				prefix, known := checked.Encapsulation()
				require.True(t, known)
				require.Len(t, prefix, 1)
			}
			require.False(t, af.MatchPacket(packets[0]))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			require.Equal(t, vni != 7, af.MatchPacket(packets[1]))
			require.Equal(t, scope, capture.PacketObservationScope(packets[1]))
		})
	}
}

func liveDetectorVXLANFrame(t *testing.T, vni uint32, payload []byte) []byte {
	t.Helper()
	innerIP := selectorTLSPacket(t, payload).Data()
	ethernet := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}
	inner := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(inner, gopacket.SerializeOptions{}, ethernet, gopacket.Payload(innerIP)))
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{198, 51, 100, 1}, DstIP: []byte{198, 51, 100, 2}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	out := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(inner.Bytes())))
	return out.Bytes()
}
