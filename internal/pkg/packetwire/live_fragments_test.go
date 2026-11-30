package packetwire

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestLiveFragmentOriginalsRefusedByLegacyAndDiskProfiles(t *testing.T) {
	packet := &data.CapturedPacket{LiveFragmentOriginals: &data.LiveFragmentOriginals{Version: LiveFragmentOriginalsVersion, OriginalLinkType: 276}}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	for _, profile := range []uint32{0, OriginalPacketViewProfile} {
		require.ErrorIs(t, ValidateBatchPacketViews(batch, profile), ErrLiveFragmentOriginalsUnsupported)
		require.ErrorIs(t, ValidateOfflineProvenanceBatchHeaders(batch, profile), ErrLiveFragmentOriginalsUnsupported)
	}
	require.ErrorIs(t, ValidateDurableOfflineBatch(batch, OfflineProvenanceVersion, FragmentOriginalsVersion), ErrLiveFragmentOriginalsUnsupported)
	require.ErrorIs(t, ValidateBatchLinkTypes(batch, LegacyLinkTypeBits), ErrWideLinkTypeUnsupported)
	require.NoError(t, ValidateBatchLinkTypes(batch, FullLinkTypeBits))
	encoded, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.ErrorIs(t, RejectOfflineProvenanceBatchWire(encoded), ErrLiveFragmentOriginalsUnsupported)
	require.ErrorIs(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(encoded), int64(len(encoded))), ErrLiveFragmentOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurableOfflineBatchWire(encoded, OfflineProvenanceVersion, FragmentOriginalsVersion), ErrLiveFragmentOriginalsUnsupported)
	packet.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, LiveFragmentOriginalsFieldNumber, protowire.VarintType), 1))
	packet.LiveFragmentOriginals = nil
	require.ErrorIs(t, ValidateBatchWithLiveFragmentOriginals(batch, OriginalPacketViewProfile), ErrLiveFragmentOriginalsUnsupported)
}
