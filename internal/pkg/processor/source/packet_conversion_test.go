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
	_, _, selected, err := localSMSResult(env)
	require.NoError(t, err)
	require.False(t, selected)
}
