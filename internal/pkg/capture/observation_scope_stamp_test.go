package capture

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestObservationScopeStampPreservesFactsAndUnrelatedMetadata(t *testing.T) {
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().AncillaryData = []any{"backend-metadata"}
	StampCapturePolicy(packet, 7)
	unknown, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "capture-1"})
	require.NoError(t, err)
	knownZero, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "capture-1", ObservationDomainKnown: true})
	require.NoError(t, err)
	require.NotEqual(t, unknown, knownZero)
	require.False(t, PacketObservationScope(packet).Available())
	StampObservationScope(packet, unknown)
	require.Equal(t, unknown, PacketObservationScope(packet))
	StampObservationScope(packet, knownZero)
	require.Equal(t, knownZero, PacketObservationScope(packet))
	require.Equal(t, uint64(7), CapturePolicyGeneration(packet))
	require.Equal(t, "backend-metadata", packet.Metadata().AncillaryData[0])
	require.Len(t, packet.Metadata().AncillaryData, 3, "replacement must not accumulate scope stamps")
	StampObservationScope(packet, observationscope.Scope{})
	require.False(t, PacketObservationScope(packet).Available())
	require.Len(t, packet.Metadata().AncillaryData, 2)
	require.Equal(t, uint64(7), CapturePolicyGeneration(packet))
	StampObservationScope(nil, knownZero)
	require.False(t, PacketObservationScope(nil).Available())
}
