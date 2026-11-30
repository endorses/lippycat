package source

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
)

// Existing fixture builders use this convenience form; production always
// handles the checked conversion's error before admitting a packet.
func convertPacketInfo(info capture.PacketInfo) *data.CapturedPacket {
	packet, err := convertPacketInfoChecked(info)
	if err != nil {
		panic(err)
	}
	return packet
}

func TestCheckedLocalConversionPreservesOriginalRecipeAndRejectsMismatch(t *testing.T) {
	info := buildTCPPacket(t, 1)
	ci := info.Packet.Metadata().CaptureInfo
	ci.CaptureLength, ci.Length = len(info.Packet.Data()), len(info.Packet.Data())
	info.Packet.Metadata().CaptureInfo = ci
	original, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, ci, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	info.Original = original
	wire, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	require.Equal(t, original.Data(), wire.Data)
	require.Same(t, &original.Data()[0], &wire.Data[0], "local annotation carrier must borrow the physical packet allocation")
	require.Equal(t, uint32(1), wire.PacketViewRecipe.Version)
	require.Equal(t, uint32(ci.CaptureLength), wire.CaptureLength)
	require.Equal(t, uint32(ci.Length), wire.OriginalLength)
	info.Packet = gopacket.NewPacket([]byte{1, 2, 3}, layers.LinkTypeEthernet, gopacket.Default)
	_, err = convertPacketInfoChecked(info)
	require.ErrorContains(t, err, "analysis view differs")
}

func TestOpaqueLocalSMSCannotUseSuppliedMetadata(t *testing.T) {
	view, err := packetview.Apply([]byte{1, 2, 3}, layers.LinkTypeEthernet, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	env := pipeline.NewDecodedPacketEnvelope(view.Packet, view.LinkType)
	env.Metadata, err = grpcadapter.MetadataFromProto(&data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{Method: "MESSAGE", CallId: "forged"}})
	require.NoError(t, err)
	_, _, selected, err := localSMSResult(env, false)
	require.NoError(t, err)
	require.False(t, selected)
}

func TestNativeCollectorRetainsOnlyOriginalPacketAllocation(t *testing.T) {
	info := buildTCPPacket(t, 1)
	ci := info.Packet.Metadata().CaptureInfo
	ci.CaptureLength, ci.Length = len(info.Packet.Data()), len(info.Packet.Data())
	original, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, ci, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	view.Packet.Metadata().CaptureInfo = ci
	info.Packet, info.Original = view.Packet, original
	source := payloadSource(t, nativeFinitePayloadCharge(t, original.Data()))
	carrier, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	require.Same(t, &original.Data()[0], &carrier.Data[0])
	source.processCapturedPacket(info, nil)
	require.Len(t, source.Batches(), 1, "metadata-aware allowance admits the envelope")
	batch := <-source.Batches()
	require.Len(t, batch.Envelopes, 1)
	require.Same(t, original, batch.Envelopes[0].Original)
	require.Same(t, &original.Data()[0], &batch.Envelopes[0].Data[0])
	require.NotNil(t, batch.Envelopes[0].Metadata)
	require.Equal(t, uint64(len(original.Data()))+batch.Envelopes[0].PreparedMetadataReservationBytes(), source.ForwardingPayloadSnapshot().Bytes)
	require.EqualValues(t, 2, source.ForwardingPayloadSnapshot().Allocations, "raw aliases once; encoded metadata has independent backing")
	batch.RunAfterProcess()
	require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
}
