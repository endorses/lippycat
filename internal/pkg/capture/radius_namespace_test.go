package capture

import (
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRADIUSAssociationNamespaceChecksVisiblePathAndClaims(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "pass", InterfaceName: "eth0"})
	require.NoError(t, err)
	makePacket := func(vlan bool) gopacket.Packet {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
		udp := &layers.UDP{SrcPort: 1234, DstPort: 1812}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		parts := []gopacket.SerializableLayer{eth}
		if vlan {
			eth.EthernetType = layers.EthernetTypeDot1Q
			parts = append(parts, &layers.Dot1Q{VLANIdentifier: 7, Type: layers.EthernetTypeIPv4})
		}
		parts = append(parts, ip, udp, gopacket.Payload([]byte{1, 2, 3}))
		b := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, parts...))
		p := gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
		p.Metadata().CaptureLength = len(b.Bytes())
		p.Metadata().Length = len(b.Bytes())
		StampObservationScope(p, scope)
		return p
	}
	plain := PacketInfo{Packet: makePacket(false), LinkType: layers.LinkTypeEthernet, ObservationScope: scope, Interface: "eth0"}
	tagged := plain
	tagged.Packet = makePacket(true)
	require.NotEqual(t, RADIUSAssociationNamespace(plain), RADIUSAssociationNamespace(tagged))
	empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	invalid := radius.NewAssociationNamespace(observationscope.Scope{}, observationscope.Scope{})
	tagged.NativeEncapsulationScope = empty
	require.Equal(t, invalid, RADIUSAssociationNamespace(tagged), "caller cannot override visible VLAN")
	plain.Interface = "wrong"
	require.Equal(t, invalid, RADIUSAssociationNamespace(plain))
	plain.Interface = "eth0"
	other, err := observationscope.New(observationscope.Facts{NodeID: "different", InterfaceName: "eth0"})
	require.NoError(t, err)
	plain.ObservationScope = other
	require.Equal(t, invalid, RADIUSAssociationNamespace(plain), "typed source cannot contradict packet stamp")
	// Partial typed source must still keep a separately supplied file path.
	partial, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "pass"})
	require.NoError(t, err)
	fileA := PacketInfo{Packet: makePacket(false), LinkType: layers.LinkTypeEthernet, SourcePath: "a.pcap", Interface: "display", ObservationScope: partial}
	StampObservationScope(fileA.Packet, partial)
	fileB := fileA
	fileB.SourcePath = "b.pcap"
	require.NotEqual(t, RADIUSAssociationNamespace(fileA), RADIUSAssociationNamespace(fileB))
	require.NotEqual(t, invalid, RADIUSAssociationNamespace(fileA))
	missing := fileA
	missing.SourcePath = ""
	missing.Interface = ""
	require.Equal(t, invalid, RADIUSAssociationNamespace(missing))

	samePathOtherArgument := fileA
	samePathOtherArgument.SourceIndex = 1
	require.NotEqual(t, RADIUSAssociationNamespace(fileA), RADIUSAssociationNamespace(samePathOtherArgument))
	samePathOtherInterface := fileA
	samePathOtherInterface.SourceInterfaceID = 1
	require.NotEqual(t, RADIUSAssociationNamespace(fileA), RADIUSAssociationNamespace(samePathOtherInterface))
	knownFacts := partial.Facts()
	knownFacts.InputFile = "a.pcap"
	knownFacts.FileArgumentIndexKnown = true
	knownFacts.FileArgumentIndex = 2
	knownScope, err := observationscope.New(knownFacts)
	require.NoError(t, err)
	conflicting := fileA
	conflicting.ObservationScope = knownScope
	StampObservationScope(conflicting.Packet, knownScope)
	require.Equal(t, invalid, RADIUSAssociationNamespace(conflicting))

}

type radiusNamespaceDirectMatcher struct{}

func (radiusNamespaceDirectMatcher) MatchRADIUSObservation(*radius.Observation) (bool, []string, []radius.AttributionReference) {
	return true, []string{"direct"}, []radius.AttributionReference{{CriterionGroupID: "direct"}}
}
func (radiusNamespaceDirectMatcher) RADIUSEvidenceCurrent(radius.AttributionReference) bool {
	return true
}

func TestRADIUSAssociationNamespaceRepresentativeAndOriginalAgreement(t *testing.T) {
	f, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
	packet.Metadata().CaptureInfo = ci
	scope, err := observationscope.New(observationscope.Facts{NodeID: "node", InterfaceName: "eth0"})
	require.NoError(t, err)
	StampObservationScope(packet, scope)
	info := PacketInfo{Packet: packet, LinkType: reader.LinkType(), Interface: "eth0", ObservationScope: scope, Provenance: &offline.PacketProvenance{Derived: true}}
	invalid := radius.NewAssociationNamespace(observationscope.Scope{}, observationscope.Scope{})
	require.Equal(t, invalid, RADIUSAssociationNamespace(info), "representative bytes cannot claim a complete empty path")
	processor, err := radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "node"})
	require.NoError(t, err)
	defer processor.Close()
	observed := processor.ProcessDomain(clockdomain.Live, packet, reader.LinkType(), "eth0", radiusNamespaceDirectMatcher{}, RADIUSAssociationNamespace(info))
	require.NotNil(t, observed)
	require.Len(t, observed.Direct, 1, "missing path does not erase independent direct packet selection")
	require.Equal(t, radius.AssociationMissing, observed.Association.Status)
	empty, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	require.NoError(t, StampDerivedEncapsulation(packet, empty))
	require.NotEqual(t, invalid, RADIUSAssociationNamespace(info), "source-owned retained checked path remains usable")
	outer := espCacheVXLAN(t, raw, 7, "198.51.100.1")
	original, err := NewOriginalRecord(outer, reader.LinkType(), gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(outer), Length: len(outer)}, packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	view.Packet.Metadata().CaptureInfo = packet.Metadata().CaptureInfo
	view.Packet.Metadata().AncillaryData = nil
	StampObservationScope(view.Packet, scope)
	StampOriginalRecord(view.Packet, original)
	prefix, known := OriginalPacketEncapsulation(original)
	require.True(t, known)
	info.Packet, info.Original, info.LinkType = view.Packet, original, view.LinkType
	require.False(t, HasPacketEncapsulationStamp(view.Packet))
	proved := RADIUSAssociationNamespace(info)
	require.NotEqual(t, invalid, proved, "exact original and recipe recover a stripped path without redundant stamp")
	info.NativeEncapsulationScope = prefix
	require.Equal(t, proved, RADIUSAssociationNamespace(info), "supplied checked carrier agrees with reconstructed original path")
	info.NativeEncapsulationScope = empty
	require.Equal(t, invalid, RADIUSAssociationNamespace(info), "visible inner empty path cannot override exact original path")
	info.NativeEncapsulationScope = observationscope.Scope{}
	require.NoError(t, StampDerivedEncapsulation(view.Packet, prefix))
	require.NotEqual(t, invalid, RADIUSAssociationNamespace(info), "checked original and retained path agree")
	wrong, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("198.51.100.1:12345"), netip.MustParseAddrPort("198.51.100.2:4789"), 8)
	require.NoError(t, err)
	wrongPrefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{wrong}})
	require.NoError(t, err)
	require.NoError(t, StampDerivedEncapsulation(view.Packet, wrongPrefix))
	require.Equal(t, invalid, RADIUSAssociationNamespace(info), "a coherent stamp cannot contradict retained original tunnel facts")
	require.NoError(t, StampDerivedEncapsulation(view.Packet, prefix))
	changed := append([]byte(nil), view.Packet.Data()...)
	changed[0] ^= 1
	modified := gopacket.NewPacket(changed, view.LinkType, gopacket.Default)
	*modified.Metadata() = *view.Packet.Metadata()
	info.Packet = modified
	require.Equal(t, invalid, RADIUSAssociationNamespace(info), "retained original must describe the actual effective bytes")
}

func TestRADIUSAssociationNamespacePreservesFileInterfaceAvailability(t *testing.T) {
	f, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	facts := observationscope.Facts{NodeID: "node", CaptureEpoch: "pass", InputFile: "same.pcap", FileArgumentIndexKnown: true}
	makeInfo := func(known bool, id uint32) PacketInfo {
		next := facts
		next.FileInterfaceIDKnown, next.FileInterfaceID = known, id
		scope, err := observationscope.New(next)
		require.NoError(t, err)
		packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
		packet.Metadata().CaptureInfo = ci
		StampObservationScope(packet, scope)
		return PacketInfo{Packet: packet, LinkType: reader.LinkType(), SourcePath: facts.InputFile, ObservationScope: scope}
	}
	unknown := makeInfo(false, 0)
	zero := makeInfo(true, 0)
	three := makeInfo(true, 3)
	unknownNS, zeroNS, threeNS := RADIUSAssociationNamespace(unknown), RADIUSAssociationNamespace(zero), RADIUSAssociationNamespace(three)
	invalid := radius.NewAssociationNamespace(observationscope.Scope{}, observationscope.Scope{})
	require.NotEqual(t, invalid, unknownNS)
	require.NotEqual(t, invalid, zeroNS)
	require.NotEqual(t, unknownNS, zeroNS, "classic/unavailable scalar0 must not invent known PCAPNG interface0")
	require.NotEqual(t, invalid, threeNS)
	require.NotEqual(t, zeroNS, threeNS)
	classic := unknown
	classic.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP}}
	require.Equal(t, unknownNS, RADIUSAssociationNamespace(classic))
	ng := unknown
	ng.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG}}
	require.Equal(t, zeroNS, RADIUSAssociationNamespace(ng), "PCAPNG provenance explicitly supplies interface0")
	ng.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, InterfaceID: 3}}
	require.Equal(t, threeNS, RADIUSAssociationNamespace(ng), "known provenance wins over unavailable scalar0")
	explicit := unknown
	explicit.SourceInterfaceID = 3
	require.Equal(t, threeNS, RADIUSAssociationNamespace(explicit))
	three.SourceInterfaceID = 4
	require.Equal(t, invalid, RADIUSAssociationNamespace(three))
	ng.SourceInterfaceID = 4
	require.Equal(t, invalid, RADIUSAssociationNamespace(ng))
	wrong := makeInfo(true, 2)
	wrong.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, InterfaceID: 3}}
	require.Equal(t, invalid, RADIUSAssociationNamespace(wrong))
}
