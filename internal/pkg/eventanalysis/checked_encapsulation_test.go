package eventanalysis

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCheckedEncapsulationNamespaceOwnership(t *testing.T) {
	at := time.Unix(62000, 0)
	info := tunnelScopePacket(t, tcpPacket(t, 40000, 443, 1000, true, nil, at), "vxlan", 7)
	physical := info.ObservationScope
	source := Source{ObservationScope: physical, NodeID: "node"}
	checked, err := sourceWithCheckedEncapsulation(source, info.NativeEncapsulationScope, info.Packet, info.LinkType, info.Original, false)
	require.NoError(t, err)
	require.Equal(t, physical, checked.ObservationScope)
	require.False(t, source.CheckedEncapsulationScope.Available(), "the caller's immutable source remains unchanged")
	require.False(t, sameSource(source, checked))
	base, with := reassemblyContext{source: source}, reassemblyContext{source: checked}
	require.Equal(t, uint64(checked.CheckedEncapsulationScope.RetainedTextBytes()), contextRetentionBytes(with)-contextRetentionBytes(base))
	require.Greater(t, sourceContextReservation(checked, "tls"), sourceContextReservation(source, "tls"))
	owned := ownedAnalysisSource(checked)
	require.Equal(t, checked.CheckedEncapsulationScope, owned.CheckedEncapsulationScope)
	encoded, err := json.Marshal(owned)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "CheckedEncapsulationScope")
	unknown, err := sourceNamespace(source)
	require.NoError(t, err)
	empty := source
	empty.CheckedEncapsulationScope = associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})
	emptyKey, err := sourceNamespace(empty)
	require.NoError(t, err)
	full, err := sourceNamespace(checked)
	require.NoError(t, err)
	require.NotEqual(t, unknown, emptyKey)
	require.NotEqual(t, emptyKey, full)
	require.NotEqual(t, unknown, full)
}

func TestCheckedEncapsulationRefusesContradictionsBeforeProgress(t *testing.T) {
	for _, path := range []string{"direct", "native", "transported"} {
		t.Run(path, func(t *testing.T) {
			r, dispatcher, _ := testRuntime(t, 32)
			t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
			at := time.Unix(63000, 0)
			plain := tcpPacket(t, 40000, 443, 1000, true, nil, at)
			// An actual visible VLAN cannot be erased by a known-empty claim.
			raw := append([]byte(nil), plain.Packet.Data()[:12]...)
			raw = append(raw, 0x81, 0, 0, 42)
			raw = append(raw, plain.Packet.Data()[12:]...)
			packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
			packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
			empty := associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})
			info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "fixture", NativeEncapsulationScope: empty}
			source := Source{NodeID: "node", CheckedEncapsulationScope: empty}
			switch path {
			case "direct":
				require.Error(t, r.ObservePacket(source, info))
			case "native":
				require.Error(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{captureadapter.FromPacketInfo(info)}))
			case "transported":
				require.Error(t, r.ObserveCaptured(source, []*data.CapturedPacket{dnsReassemblyCaptured(info, "tls")}))
			}
			require.False(t, r.watermarkKnown)
			require.Zero(t, r.identity.Stats().Lookups)
			require.Empty(t, r.activeTCPFlows)
		})
	}
}

func TestCheckedEncapsulationUnavailableRepresentation(t *testing.T) {
	at := time.Unix(64000, 0)
	plain := tcpPacket(t, 40000, 443, 1000, true, nil, at)
	info := tunnelScopePacket(t, plain, "esp", 7)
	// Deliberately stop before ESP interpretation. Its visible outer IP is not
	// a complete known-empty encapsulation path.
	opaque, err := capture.NewOriginalRecord(info.Original.Data(), info.Original.LinkType(), info.Original.CaptureInfo(), packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	_, known := capture.OriginalPacketEncapsulation(opaque)
	require.False(t, known)
	_, err = sourceWithCheckedEncapsulation(Source{}, observationscope.Scope{}, info.Packet, info.LinkType, opaque, false)
	require.Error(t, err)
	empty := associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})
	for _, representative := range []bool{false, true} {
		packet := plain.Packet
		if !representative {
			packet = packetview.Decode(info.Original.Data(), info.Original.LinkType()).Packet
		}
		_, err := sourceWithCheckedEncapsulation(Source{CheckedEncapsulationScope: empty}, observationscope.Scope{}, packet, layers.LinkTypeEthernet, nil, representative)
		require.Error(t, err)
		result, err := sourceWithCheckedEncapsulation(Source{}, observationscope.Scope{}, packet, layers.LinkTypeEthernet, nil, representative)
		require.NoError(t, err)
		require.False(t, result.CheckedEncapsulationScope.Available())
	}
	// Explicitly representative provenance reaches the same native boundary.
	r, dispatcher, _ := testRuntime(t, 32)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	plain.Provenance = &offline.PacketProvenance{Derived: true}
	plain.NativeEncapsulationScope = empty
	require.Error(t, r.ObservePacket(Source{}, plain))
	require.False(t, r.watermarkKnown)
	malformed := Source{CheckedEncapsulationScope: associationObservationScope(t, observationscope.Facts{NodeID: "hidden", EncapsulationKnown: true})}
	require.Error(t, r.ObserveCaptured(malformed, []*data.CapturedPacket{{TimestampNs: at.UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 40000, DstPort: 443, Transport: "tcp"}}}))
	require.False(t, r.watermarkKnown)
}

func TestCheckedEncapsulationOriginalMustDescribeEffectivePacket(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 32)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	at := time.Unix(64500, 0)
	plain := tcpPacket(t, 40000, 443, 1000, true, nil, at)
	info := tunnelScopePacket(t, plain, "vxlan", 7)
	other := tcpPacket(t, 40000, 443, 5000, true, nil, at)
	info.Packet = other.Packet
	info.NativeEncapsulationScope = observationscope.Scope{}
	require.Error(t, r.ObservePacket(Source{NodeID: "node"}, info))
	require.False(t, r.watermarkKnown)
	require.Zero(t, r.identity.Stats().Lookups)
	require.Empty(t, r.activeTCPFlows)
}

func TestCheckedEncapsulationTransportedRepresentativeStaysUnavailable(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 32)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	info := tcpPacket(t, 40000, 443, 1000, true, nil, time.Unix(64700, 0))
	raw := dnsReassemblyCaptured(info, "tls")
	raw.OfflineProvenance = &data.OfflinePacketProvenance{Representation: 2, Derived: true}
	empty := associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})
	require.Error(t, r.ObserveCaptured(Source{CheckedEncapsulationScope: empty}, []*data.CapturedPacket{raw}))
	require.False(t, r.watermarkKnown)
	require.Zero(t, r.identity.Stats().Lookups)
}

func TestCheckedEncapsulationUnknownMetadataCannotBorrowNativeOwner(t *testing.T) {
	r, dispatcher, sink := parserIdentityRuntime(t, false)
	source := Source{NodeID: "node", CaptureSource: "physical"}
	at := time.Unix(65000, 0)
	hello, split := testClientHello(), 5
	observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1000, true, nil, at), false, "tls")
	observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001, false, hello[:split], at.Add(time.Millisecond)), false, "tls")
	parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), false)
	original := parserIdentityRetiredTCP(t, dispatcher, sink)
	// Legacy metadata remains accepted, but has no evidence selecting the
	// known-empty path of the active parser (or any particular tunnel path).
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{{TimestampNs: at.Add(3 * time.Millisecond).UnixNano(), InterfaceName: "fixture", Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 40000, DstPort: 443, Transport: "tcp"}}}))
	observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], at.Add(4*time.Millisecond)), false, "tls")
	r.EOF()
	distinct := make(map[string]bool)
	completed := 0
	for _, event := range parserIdentityEvents(t, dispatcher, sink) {
		if event, ok := event.(events.ConnEvent); ok && event.Envelope().Flow.Protocol == flowid.ProtocolTCP {
			distinct[event.Envelope().UID] = true
		}
		if event, ok := event.(events.TLSEvent); ok {
			completed++
			require.Equal(t, original.Envelope().UID, event.Envelope().UID)
		}
	}
	require.Len(t, distinct, 2)
	require.Equal(t, 1, completed)
}
