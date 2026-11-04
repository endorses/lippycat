//go:build hunter || tap || all

package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func provenanceTestTCPPacket(t *testing.T, seq uint32, payload []byte) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}}
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: seq, ACK: true, PSH: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	bytes := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(bytes, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(bytes.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 123), CaptureLength: len(bytes.Bytes()), Length: len(bytes.Bytes()), InterfaceIndex: 99}
	scope, err := observationscope.New(observationscope.Facts{NodeID: "capture-node", CaptureEpoch: "file-pass", InputFile: "trace.pcapng", FileArgumentIndex: 4, FileArgumentIndexKnown: true, FileSectionID: 2, FileSectionIDKnown: true, FileInterfaceID: 7, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	capture.StampCapturePolicy(packet, 13)
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "file-input", SourcePath: "trace.pcapng", SourceIndex: 4, SourceSequence: 11, SourceInterfaceID: 7, ObservationScope: scope, Provenance: &offline.PacketProvenance{
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, SectionID: 2, InterfaceID: 7, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
		Locator: offline.Locator{BackingID: 3, Offset: 400, Length: uint32(len(bytes.Bytes()))}, SourcePath: "trace.pcapng", SourceIndex: 4, PhysicalOrdinal: 17, LogicalSequence: 11,
		OriginalCapture: packet.Metadata().CaptureInfo, OriginalLinkType: layers.LinkTypeRaw, EffectiveCapture: packet.Metadata().CaptureInfo, EffectiveLinkType: layers.LinkTypeRaw,
	}}
}

func TestVoIPObservedPacketReplayKindUsesSuppliedFacts(t *testing.T) {
	for _, name := range []string{"path", "scope", "embedded scope", "provenance", "live"} {
		t.Run(name, func(t *testing.T) {
			info := provenanceTestTCPPacket(t, 1, []byte("payload"))
			if name != "path" {
				info.SourcePath = ""
			}
			if name != "provenance" {
				info.Provenance = nil
			}
			if name == "embedded scope" {
				capture.StampObservationScope(info.Packet, info.ObservationScope)
				info.ObservationScope = observationscope.Scope{}
			}
			if name == "live" || name == "provenance" {
				info.ObservationScope = observationscope.Scope{}
			}
			env := envelopeForObservedVoIPPacket(info)
			kind := pipeline.SourcePCAPReplay
			if name == "live" {
				kind = pipeline.SourceLiveCapture
			}
			require.Equal(t, kind, env.Source.Kind)
			require.Same(t, info.Provenance, env.Source.PacketProvenance)
			require.Equal(t, info.SourceSequence, env.Source.LogicalSequence)
			require.Equal(t, info.SourceIndex, env.Source.ArgumentIndex)
			if kind == pipeline.SourcePCAPReplay {
				require.EqualValues(t, 7, env.Source.InterfaceIndex)
			} else {
				require.EqualValues(t, 99, env.Source.InterfaceIndex)
			}
			require.Equal(t, info.Packet.Metadata().Timestamp, env.CaptureTime)
			require.EqualValues(t, 13, env.Source.CapturePolicyGeneration)
		})
	}
}
