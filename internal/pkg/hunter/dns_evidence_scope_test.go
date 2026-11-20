//go:build hunter || all

package hunter

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func dnsEvidenceInputs(t *testing.T, transport, name string) []capture.PacketInfo {
	t.Helper()
	frame := nativeDNSFrame(t, name)
	if transport == "split" {
		return nativeDNSOriginals(t, frame[:3], frame[3:])
	}
	if transport == "coalesced" {
		return nativeDNSOriginals(t, append(frame, nativeDNSFrame(t, "q83bc7v1zx294hj56nk0m4pt7res9w2yb.selected.test")...))
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 53)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(frame[2:])))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return []capture.PacketInfo{{Packet: packet, LinkType: layers.LinkTypeEthernet}}
}

func dnsEvidenceGeneration(t *testing.T, input []capture.PacketInfo, generation int) {
	t.Helper()
	for i := range input {
		tcp, ok := input[i].Packet.TransportLayer().(*layers.TCP)
		if !ok {
			continue
		}
		eth := *input[i].Packet.LinkLayer().(*layers.Ethernet)
		ip := *input[i].Packet.NetworkLayer().(*layers.IPv4)
		header := *tcp
		header.Seq += uint32(generation * 10000)
		require.NoError(t, header.SetNetworkLayerForChecksum(&ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &header, gopacket.Payload(tcp.Payload)))
		packet := gopacket.NewPacket(buffer.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = input[i].Packet.Metadata().CaptureInfo
		input[i].Packet = packet
	}
}

func dnsEvidenceOutput(t *testing.T, f *nativeDNSHarness, originals []capture.PacketInfo) []*pipeline.PacketEnvelope {
	t.Helper()
	require.NoError(t, f.processor.FinishCapture(context.Background()))
	f.h.packetProducer.SendBatch()
	var output []*pipeline.PacketEnvelope
	for _, batch := range f.batches {
		for _, packet := range batch.Packets {
			require.Less(t, packet.Source.LogicalSequence, uint64(len(originals)))
			info := originals[packet.Source.LogicalSequence]
			require.Equal(t, info.Packet.Data(), packet.Data)
			require.True(t, info.Packet.Metadata().Timestamp.Equal(packet.CaptureTime))
			require.Equal(t, info.ObservationScope, packet.Source.ObservationScope)
			output = append(output, packet)
		}
	}
	return output
}

func dnsEvidenceScope(t *testing.T, info *capture.PacketInfo, variant string, second bool) {
	t.Helper()
	facts := observationscope.Facts{NodeID: "evidence-node", ProducerSessionID: "producer", CaptureEpoch: "capture", InterfaceName: "eth0", InputFile: "input.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
	id := uint32(7)
	if second {
		switch variant {
		case "interface":
			facts.InterfaceName = "eth1"
		case "file":
			facts.InputFile = "other.pcapng"
			facts.FileArgumentIndex = 1
		case "epoch":
			facts.CaptureEpoch = "other-capture"
		case "tunnel":
			id = 8
		}
	}
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	info.ObservationScope, info.Interface, info.SourcePath = scope, facts.InterfaceName, facts.InputFile
	capture.StampObservationScope(info.Packet, scope)
	if variant == "tunnel" {
		// This is a derived local view whose checked tunnel prefix was retained
		// by its source owner; no physical-original pointer is manufactured.
		layer, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("198.51.100.1:40000"), netip.MustParseAddrPort("198.51.100.2:4789"), id)
		require.NoError(t, err)
		prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
		require.NoError(t, err)
		info.NativeEncapsulationScope = prefix
		require.NoError(t, capture.StampDerivedEncapsulation(info.Packet, prefix))
	}
}

func TestHunterDNSCompletedEvidenceIsolatesPhysicalSources(t *testing.T) {
	for _, transport := range []string{"udp", "split", "coalesced"} {
		for _, variant := range []string{"same", "policy", "interface", "file", "epoch", "tunnel"} {
			t.Run(transport+"/"+variant, func(t *testing.T) {
				f := nativeDNSPath(t, dnsNativeRule("domain", "*.selected.test"))
				analyzer := NewDNSProcessorWithObservationClock(true, observationclock.NewReplay())
				t.Cleanup(analyzer.Stop)
				f.h.dnsProcessor = analyzer
				f.h.packetProducer.SetDNSMetadataProvider(analyzer)
				var originals []capture.PacketInfo
				for group := 0; group < 3; group++ {
					if variant == "policy" && group == 1 {
						require.NoError(t, f.h.packetProducer.ApplySelectionPolicy(func() error {
							return f.filter.UpdateFiltersChecked([]*management.Filter{dnsNativeRule("domain", "*.selected.test"), dnsNativeRule("other", "unrelated.invalid")})
						}))
					}
					input := dnsEvidenceInputs(t, transport, "q83bc7v1zx294hj56nk0m4pt7res9w2ya.selected.test")
					dnsEvidenceGeneration(t, input, group)
					for i := range input {
						dnsEvidenceScope(t, &input[i], variant, group == 1)
						input[i].SourceSequence = uint64(len(originals) + i)
					}
					originals = append(originals, input...)
					f.feed(input)
				}
				seen := dnsEvidenceOutput(t, f, originals)
				products := 3
				perMessage := int64(1)
				if transport == "split" {
					products *= 2
				}
				if transport == "coalesced" {
					perMessage = 2
				}
				require.Len(t, seen, products, "source isolation does not alter completed local selection")
				for _, packet := range seen {
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(packet.Metadata.Payload, metadata))
					if transport == "udp" {
						require.NotNil(t, metadata.Dns)
						require.Positive(t, metadata.Dns.EntropyScore)
						require.Positive(t, metadata.Dns.TunnelingScore)
					} else {
						require.Nil(t, metadata.Dns, "split/coalesced originals do not masquerade as one whole DNS message")
					}
				}
				reports := analyzer.GetSuspiciousDomains(0, 10)
				counts := make([]int64, 0, len(reports))
				for _, report := range reports {
					require.Equal(t, "selected.test", report.Domain)
					require.Positive(t, report.Score)
					counts = append(counts, report.QueryCount)
				}
				sort.Slice(counts, func(i, j int) bool { return counts[i] < counts[j] })
				if variant == "same" || variant == "policy" {
					require.Equal(t, []int64{3 * perMessage}, counts)
				} else {
					require.Equal(t, []int64{perMessage, 2 * perMessage}, counts, "different sources must not share evidence; returning to the first source must continue only its evidence")
				}
				require.Zero(t, f.processor.Stats().RetainedBytes)
			})
		}
	}
}
