package dns

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestAnalyzerStampedSourcesKeepIndependentEvidence(t *testing.T) {
	a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
	t.Cleanup(a.Stop)
	for _, name := range []string{"eth0", "eth1"} {
		packet := createDNSQueryPacket("q83bc7v1zx294hj56nk0m4pt7res9w2ya.example.test")
		packet.Metadata().Timestamp = time.Unix(100, 0)
		capture.StampObservationScope(packet, trackerScope(t, "edge", name))
		require.NotNil(t, a.ProcessPacket(packet))
	}
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 2, "independent physical sources cannot combine domain evidence")
	for _, report := range reports {
		require.EqualValues(t, 1, report.QueryCount)
	}
}

const evidenceQuery = "q83bc7v1zx294hj56nk0m4pt7res9w2ya.example.test"

func evidenceScope(t *testing.T, facts observationscope.Facts) observationscope.Scope {
	t.Helper()
	s, err := observationscope.New(facts)
	require.NoError(t, err)
	return s
}

func evidenceMessage(t *testing.T) PacketMessage {
	t.Helper()
	return PacketMessage{
		Metadata:    &types.DNSMetadata{QueryName: evidenceQuery, QueryType: "A"},
		CaptureInfo: gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}, TimestampKnown: true,
		ObservationScope:          trackerScope(t, "edge", "eth0"),
		CheckedEncapsulationScope: evidenceScope(t, observationscope.Facts{EncapsulationKnown: true}),
	}
}

func TestAnalyzerMessagePreservesPhysicalFactsAndPath(t *testing.T) {
	for _, kind := range []string{"node", "session", "epoch", "interface", "index-zero", "index", "file", "file-section", "domain-zero", "vlan", "vxlan", "esp"} {
		t.Run(kind, func(t *testing.T) {
			a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
			t.Cleanup(a.Stop)
			first, next := evidenceMessage(t), evidenceMessage(t)
			facts := next.ObservationScope.Facts()
			switch kind {
			case "node":
				facts.NodeID = "other-edge"
			case "session":
				facts.ProducerSessionID = "session2"
			case "epoch":
				facts.CaptureEpoch = "epoch2"
			case "interface":
				facts.InterfaceName = "eth1"
			case "index-zero":
				facts.InterfaceIndexKnown = true
			case "index":
				facts.InterfaceIndexKnown, facts.InterfaceIndex = true, 4
			case "file":
				facts.InputFile = "private-input.pcap"
			case "file-section":
				facts.FileSectionIDKnown, facts.FileSectionID = true, 7
			case "domain-zero":
				facts.ObservationDomainKnown = true
			case "vlan", "vxlan", "esp":
				var layer observationscope.Layer
				var err error
				switch kind {
				case "vlan":
					layer, err = observationscope.NewVLANLayer(0x8100, 42)
				case "vxlan":
					layer, err = observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:1234"), netip.MustParseAddrPort("192.0.2.2:4789"), 7)
				case "esp":
					layer, err = observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), 7)
				}
				require.NoError(t, err)
				next.CheckedEncapsulationScope = evidenceScope(t, observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
			}
			next.ObservationScope = evidenceScope(t, facts)
			a.AnalyzeMessage(first)
			a.AnalyzeMessage(next)
			reports := a.GetSuspiciousDomains(0, 10)
			require.Len(t, reports, 2)
			for _, report := range reports {
				require.EqualValues(t, 1, report.QueryCount)
			}
			// Same physical context accumulates under its existing global owner.
			a.AnalyzeMessage(next)
			counts := []int64{}
			for _, report := range a.GetSuspiciousDomains(0, 10) {
				counts = append(counts, report.QueryCount)
			}
			require.ElementsMatch(t, []int64{1, 2}, counts)
			require.NotContains(t, fmt.Sprint(reports), "private-input.pcap")
		})
	}
}

func TestAnalyzerMessageUnavailableContextIsStateless(t *testing.T) {
	for _, kind := range []string{"source", "node", "path", "noncanonical-path"} {
		t.Run(kind, func(t *testing.T) {
			a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
			t.Cleanup(a.Stop)
			m := evidenceMessage(t)
			switch kind {
			case "source":
				m.ObservationScope = observationscope.Scope{}
			case "node":
				m.ObservationScope = evidenceScope(t, observationscope.Facts{InterfaceName: "eth0"})
			case "path":
				m.CheckedEncapsulationScope = observationscope.Scope{}
			case "noncanonical-path":
				m.CheckedEncapsulationScope = evidenceScope(t, observationscope.Facts{NodeID: "unrelated", EncapsulationKnown: true})
			}
			m.Metadata.TunnelingScore = 1
			a.AnalyzeMessage(m)
			require.Positive(t, m.Metadata.EntropyScore)
			require.Zero(t, m.Metadata.TunnelingScore)
			require.Zero(t, a.tunneling.Stats().Domains)
		})
	}
}

func TestAnalyzerScopedEvidenceSharesGlobalBoundsAndBoundary(t *testing.T) {
	a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
	t.Cleanup(a.Stop)
	a.tunneling.maxDomains = 2
	for i := 0; i < 8; i++ {
		m := evidenceMessage(t)
		m.ObservationScope = trackerScope(t, "edge", fmt.Sprint("eth", i))
		a.AnalyzeMessage(m)
		require.LessOrEqual(t, a.tunneling.Stats().Domains, 2)
	}
	a.AdvanceBoundary(time.Unix(100, 0))
	require.Zero(t, a.tunneling.Stats().Domains)
	m := evidenceMessage(t)
	a.AnalyzeMessage(m)
	require.Zero(t, a.tunneling.Stats().Domains, "old physical completion cannot recreate evidence")
	m.CaptureInfo.Timestamp = time.Unix(101, 0)
	a.AnalyzeMessage(m)
	require.Equal(t, 1, a.tunneling.Stats().Domains)
	a.Stop()
	a.AnalyzeMessage(evidenceMessage(t))
	require.Equal(t, 1, a.tunneling.Stats().Domains)
}

func TestPacketMessagePrivateContextDoesNotSerialize(t *testing.T) {
	m := evidenceMessage(t)
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		encoded, err := marshal(m)
		require.NoError(t, err)
		for _, name := range []string{"ObservationScope", "CheckedEncapsulationScope", "observationscope", "checkedencapsulationscope", "eth0", "edge"} {
			require.NotContains(t, string(encoded), name)
		}
	}
}

func TestAnalyzerIncompleteStampedContextNeverFallsBackToLegacy(t *testing.T) {
	for _, kind := range []string{"source-only", "path-only", "empty-path-only", "original-only"} {
		t.Run(kind, func(t *testing.T) {
			a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
			t.Cleanup(a.Stop)
			packet := createDNSQueryPacket(evidenceQuery)
			packet.Metadata().Timestamp = time.Unix(100, 0)
			switch kind {
			case "source-only":
				capture.StampObservationScope(packet, evidenceScope(t, observationscope.Facts{NodeID: "edge"}))
			case "path-only", "empty-path-only":
				var path []observationscope.Layer
				if kind == "path-only" {
					vlan, err := observationscope.NewVLANLayer(0x8100, 7)
					require.NoError(t, err)
					path = []observationscope.Layer{vlan}
				}
				require.False(t, capture.HasPacketEncapsulationStamp(packet))
				require.NoError(t, capture.StampDerivedEncapsulation(packet, evidenceScope(t, observationscope.Facts{EncapsulationKnown: true, Layers: path})))
				require.True(t, capture.HasPacketEncapsulationStamp(packet))
			case "original-only":
				packet.Metadata().CaptureLength, packet.Metadata().Length = len(packet.Data()), len(packet.Data())
				record, err := capture.NewOriginalRecord(packet.Data(), layers.LinkTypeEthernet, packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
				require.NoError(t, err)
				capture.StampOriginalRecord(packet, record)
			}
			metadata := a.ProcessPacket(packet)
			require.NotNil(t, metadata)
			require.Positive(t, metadata.EntropyScore)
			require.Zero(t, metadata.TunnelingScore)
			require.Zero(t, a.tunneling.Stats().Domains)
		})
	}
	// Unrelated ancillary metadata is not source evidence and keeps the direct
	// API's established legacy compatibility namespace.
	a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
	t.Cleanup(a.Stop)
	for _, generation := range []uint64{1, 2} {
		packet := createDNSQueryPacket(evidenceQuery)
		packet.Metadata().Timestamp = time.Unix(100, 0)
		packet.Metadata().AncillaryData = []any{"unrelated"}
		capture.StampCapturePolicy(packet, generation)
		require.NotNil(t, a.ProcessPacket(packet))
	}
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 2, reports[0].QueryCount)
}

func TestAnalyzerStampedPolicyGenerationDoesNotSplitPhysicalEvidence(t *testing.T) {
	a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
	t.Cleanup(a.Stop)
	for _, generation := range []uint64{1, 2} {
		packet := createDNSQueryPacket(evidenceQuery)
		packet.Metadata().Timestamp = time.Unix(100, 0)
		capture.StampObservationScope(packet, trackerScope(t, "edge", "eth0"))
		capture.StampCapturePolicy(packet, generation)
		require.NotNil(t, a.ProcessPacket(packet))
	}
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 2, reports[0].QueryCount)
}

func TestAnalyzerTransformedOriginalRequiresCheckedPathStamp(t *testing.T) {
	a := NewAnalyzerWithObservationClock(true, observationclock.NewReplay())
	t.Cleanup(a.Stop)
	inner := createDNSQueryPacket(evidenceQuery)
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner.Data())))
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	recipe := packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	original, err := capture.NewOriginalRecord(buffer.Bytes(), layers.LinkTypeEthernet, ci, recipe)
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), recipe)
	require.NoError(t, err)
	require.Equal(t, packetview.Terminal, view.Status)
	require.Equal(t, inner.Data(), view.Packet.Data())
	view.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ci.Timestamp, CaptureLength: len(view.Packet.Data()), Length: len(view.Packet.Data())}
	capture.StampObservationScope(view.Packet, trackerScope(t, "edge", "eth0"))
	capture.StampOriginalRecord(view.Packet, original)
	require.False(t, capture.HasPacketEncapsulationStamp(view.Packet))
	metadata := a.ProcessPacket(view.Packet)
	require.NotNil(t, metadata)
	require.Positive(t, metadata.EntropyScore)
	require.Zero(t, metadata.TunnelingScore)
	require.Zero(t, a.tunneling.Stats().Domains, "recipe-only context must not seed a shorter physical namespace")
	prefix, known := capture.OriginalPacketEncapsulation(original)
	require.True(t, known)
	require.NoError(t, capture.StampDerivedEncapsulation(view.Packet, prefix))
	metadata = a.ProcessPacket(view.Packet)
	require.NotNil(t, metadata)
	require.Positive(t, metadata.TunnelingScore)
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount, "only the correctly stamped observation seeds evidence")
}
