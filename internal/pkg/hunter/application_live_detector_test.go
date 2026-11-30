//go:build hunter || tap || all

package hunter

import (
	"bytes"
	"context"
	"crypto/md5"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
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
			infos := readLiveDetectorFrames(t, frames)
			require.Len(t, infos, 2)
			scope, err := observationscope.New(observationscope.Facts{InterfaceName: "eth0", CaptureEpoch: "activation", IPVersion: 4, EncapsulationKnown: true})
			require.NoError(t, err)
			for _, info := range infos {
				packet := info.Packet
				require.NotNil(t, packet.Layer(layers.LayerTypeTCP))
				capture.StampObservationScope(packet, scope)
				checked, known := capture.PacketEncapsulationScope(packet)
				require.True(t, known)
				prefix, known := checked.Encapsulation()
				require.True(t, known)
				require.Len(t, prefix, 1)
			}
			require.False(t, af.MatchPacket(infos[0].Packet))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			require.Equal(t, vni != 7, af.MatchPacket(infos[1].Packet))
			require.Equal(t, scope, capture.PacketObservationScope(infos[1].Packet))
		})
	}
}

func readLiveDetectorFrames(t *testing.T, frames [][]byte) []capture.PacketInfo {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tunnels.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, raw := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	require.NoError(t, file.Close())
	var packets []capture.PacketInfo
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{SourceNodeID: "edge"}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			packets = append(packets, info)
		}
		return nil
	}))
	return packets
}

func liveDetectorVXLANFrame(t *testing.T, vni uint32, payload []byte) []byte {
	t.Helper()
	_, outer := liveDetectorWrapIPv4(t, vni, selectorTLSPacket(t, payload).Data())
	return outer
}

func liveDetectorWrapIPv4(t *testing.T, vni uint32, innerIP []byte) (innerFrame, outerFrame []byte) {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}
	inner := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(inner, gopacket.SerializeOptions{}, ethernet, gopacket.Payload(innerIP)))
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{198, 51, 100, 1}, DstIP: []byte{198, 51, 100, 2}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	out := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(inner.Bytes())))
	return inner.Bytes(), out.Bytes()
}

func TestHunterSelectsSameVXLANFragmentBeforeAndAfterOriginalPreservation(t *testing.T) {
	for _, depth := range []int{1, 2} {
		t.Run(fmt.Sprintf("depth-%d", depth), func(t *testing.T) { checkHunterOriginalFragmentSelection(t, depth) })
	}
}

func checkHunterOriginalFragmentSelection(t *testing.T, depth int) {
	t.Helper()
	hello := selectorClientHello(nil)
	complete := selectorTLSPacket(t, hello)
	ip := *complete.NetworkLayer().(*layers.IPv4)
	ip.Id, ip.FragOffset = 37, 1
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &ip, gopacket.Payload(hello)))
	inner, outer := liveDetectorWrapIPv4(t, 37, buffer.Bytes())
	for i := 1; i < depth; i++ {
		network := packetview.DecodeOuter(outer, layers.LinkTypeEthernet).Packet.NetworkLayer()
		_, outer = liveDetectorWrapIPv4(t, uint32(37+i), append(bytes.Clone(network.LayerContents()), network.LayerPayload()...))
	}

	infos := readLiveDetectorFrames(t, [][]byte{outer})
	require.Len(t, infos, 1)
	env := captureadapter.FromPacketInfo(infos[0], pipeline.SourcePCAPReplay)
	wire, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(env)
	require.NoError(t, err)
	require.Equal(t, outer, wire.Data)
	require.Len(t, wire.GetPacketViewRecipe().GetSteps(), depth)
	for _, step := range wire.PacketViewRecipe.Steps {
		require.Equal(t, data.PacketViewStep_VXLAN_EXTRACT, step.Kind)
	}
	require.NoError(t, packetwire.ValidateBatchRepresentations(&data.PacketBatch{Packets: []*data.CapturedPacket{wire}}, packetwire.OriginalPacketViewProfile, packetwire.OfflineProvenanceVersion))
	replayed, _, err := packetwire.AnalysisPacketWithOfflineProvenance(wire)
	require.NoError(t, err)

	innerIP := &management.Filter{Id: "inner-ip", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1"}
	outerIP := &management.Filter{Id: "outer-ip", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "198.51.100.1"}
	tls := &management.Filter{Id: "tls", Enabled: true, Type: management.FilterType_FILTER_TLS_JA3, Pattern: fmt.Sprintf("%x", md5.Sum([]byte("771,4865,,,")))}
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{tls}))
	matched, ids := af.MatchPacketWithIDs(complete)
	require.True(t, matched)
	require.Equal(t, []string{"tls"}, ids, "the same ClientHello selects on a complete TCP packet")

	for _, tc := range []struct {
		name   string
		packet gopacket.Packet
	}{
		{"detached inner frame", packetview.DecodeOuter(inner, layers.LinkTypeEthernet).Packet},
		{"native capture", infos[0].Packet},
		{"profile 1 replay", replayed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, inner, tc.packet.Data())
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{outerIP, tls}))
			matched, ids := af.MatchPacketWithIDs(tc.packet)
			require.False(t, matched)
			require.Empty(t, ids)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{innerIP, outerIP, tls}))
			matched, ids, proof := af.MatchPacketWithSelectionProof(tc.packet)
			require.True(t, matched)
			require.Equal(t, []string{"inner-ip"}, ids)
			current, currentIDs := af.CurrentSelection(proof)
			require.True(t, current)
			require.Equal(t, ids, currentIDs)
		})
	}
}
