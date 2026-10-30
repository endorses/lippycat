package captureadapter

import (
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestObservationScopeSurvivesLocalAdapterAndPacketCallbacks(t *testing.T) {
	for _, kind := range []pipeline.SourceKind{pipeline.SourceLiveCapture, pipeline.SourcePCAPReplay} {
		t.Run(map[pipeline.SourceKind]string{pipeline.SourceLiveCapture: "live", pipeline.SourcePCAPReplay: "file"}[kind], func(t *testing.T) {
			scope, err := observationscope.New(observationscope.Facts{
				NodeID: "edge", ProducerSessionID: "session", CaptureEpoch: "epoch",
				InterfaceName: "eth0", InterfaceIndex: 17, InterfaceIndexKnown: true,
				InputFile: "input.pcapng", FileArgumentIndex: 2, FileArgumentIndexKnown: true,
				FileSectionID: 3, FileSectionIDKnown: true, FileInterfaceIDKnown: true,
				ObservationDomainKnown: true, IPVersion: 6, EncapsulationKnown: true,
			})
			require.NoError(t, err)
			packet := gopacket.NewPacket([]byte{0x60}, layers.LinkTypeRaw, gopacket.Default)
			info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, ObservationScope: scope}
			envelope := FromPacketInfo(info, kind)
			require.Equal(t, scope, envelope.Source.ObservationScope)
			roundTrip := ToPacketInfo(envelope)
			require.Equal(t, scope, roundTrip.ObservationScope)
			require.False(t, capture.PacketObservationScope(roundTrip.Packet).Available(), "read-only adapters must not stamp an already-published packet")
			// Reset must not retain the preceding source's scope.
			ResetFromPacketInfo(envelope, capture.PacketInfo{Packet: gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)}, kind)
			require.False(t, envelope.Source.ObservationScope.Available())
		})
	}
}

func TestObservationScopeAdapterReadsPacketStampWithoutMutatingIt(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{ObservationDomainKnown: true})
	require.NoError(t, err)
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	capture.StampObservationScope(packet, scope) // Exclusive producer boundary.
	ancillary := append([]any(nil), packet.Metadata().AncillaryData...)
	envelope := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkTypeRaw)
	// A legacy wrapper omitted its new provenance field; neither direction
	// should clear the packet's already-supplied scope.
	require.Equal(t, scope, ToPacketInfo(envelope).ObservationScope)
	require.Equal(t, scope, FromPacketInfo(capture.PacketInfo{Packet: packet}).Source.ObservationScope)
	require.Equal(t, ancillary, packet.Metadata().AncillaryData)
}

func TestPacketInfoScopeTakesPrecedenceOverPacketStamp(t *testing.T) {
	stamp, err := observationscope.New(observationscope.Facts{CaptureEpoch: "older"})
	require.NoError(t, err)
	explicit, err := observationscope.New(observationscope.Facts{CaptureEpoch: "current"})
	require.NoError(t, err)
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	capture.StampObservationScope(packet, stamp)
	require.Equal(t, explicit, FromPacketInfo(capture.PacketInfo{Packet: packet, ObservationScope: explicit}).Source.ObservationScope)
}

func TestObservationScopeConversionDoesNotMutateBorrowedPacket(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "capture", ObservationDomainKnown: true})
	require.NoError(t, err)
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().AncillaryData = []any{"retained"}
	envelope := pipeline.NewDecodedPacketEnvelope(packet, layers.LinkTypeRaw)
	envelope.Source.ObservationScope = scope
	var results [8]capture.PacketInfo
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = ToPacketInfo(envelope)
		}(i)
	}
	wg.Wait()
	for _, result := range results {
		require.Same(t, packet, result.Packet)
		require.Equal(t, scope, result.ObservationScope)
	}
	require.Equal(t, []any{"retained"}, packet.Metadata().AncillaryData)
	// Local provenance cannot silently change the existing packet wire format.
	withScope, err := grpcadapter.ToCapturedPacket(envelope)
	require.NoError(t, err)
	envelope.Source.ObservationScope = observationscope.Scope{}
	withoutScope, err := grpcadapter.ToCapturedPacket(envelope)
	require.NoError(t, err)
	require.Equal(t, withoutScope, withScope)
	decoded, err := grpcadapter.FromCapturedPacket(withScope, pipeline.SourceProvenance{})
	require.NoError(t, err)
	require.False(t, decoded.Source.ObservationScope.Available())
}
