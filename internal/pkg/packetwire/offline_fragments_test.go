package packetwire

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestOfflineFragmentOriginalsRequireTheirSeparateProfile(t *testing.T) {
	packet := &data.CapturedPacket{OfflineFragmentOriginals: &data.OfflineFragmentOriginals{Version: FragmentOriginalsVersion}}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	for _, profile := range []uint32{0, OfflineProvenanceVersion} {
		require.ErrorIs(t, ValidateBatchRepresentations(batch, OriginalPacketViewProfile, profile), ErrFragmentOriginalsUnsupported)
	}
	_, err := ValidateOfflinePacketProvenance(packet)
	require.ErrorIs(t, err, ErrFragmentOriginalsUnsupported)
	wire, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.ErrorIs(t, RejectOfflineProvenanceBatchReader(bytes.NewReader(wire), int64(len(wire))), ErrFragmentOriginalsUnsupported)
	for _, profile := range []uint32{0, OfflineProvenanceVersion} {
		require.ErrorIs(t, ValidateOfflineProvenanceBatchWire(wire, profile), ErrFragmentOriginalsUnsupported)
	}
	packet.OfflineFragmentOriginals = nil
	shadow := protowire.AppendBytes(protowire.AppendTag(nil, OfflineFragmentOriginalsFieldNumber, protowire.BytesType), nil)
	packet.ProtoReflect().SetUnknown(shadow)
	require.Error(t, ValidateBatchWithOfflineFragmentOriginals(batch, OriginalPacketViewProfile))
}

func TestOfflineFragmentOriginalsBoundsAndAttribution(t *testing.T) {
	tooLarge := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: make([]byte, constants.MaxGRPCMessageSize)}}}
	require.ErrorContains(t, ValidateBatchWithOfflineFragmentOriginals(tooLarge, OriginalPacketViewProfile), "gRPC message limit")

	packet := &data.CapturedPacket{
		OfflineProvenance: &data.OfflinePacketProvenance{Representation: uint32(OfflineDerivedRepresentative), Derived: true},
		OfflineFragmentOriginals: &data.OfflineFragmentOriginals{Version: FragmentOriginalsVersion,
			Records: []*data.OfflineFragmentRecord{{Data: []byte{1}, Capture: &data.OfflineCaptureInfo{CaptureLength: 1, OriginalLength: 1}}}},
	}
	require.NoError(t, validateOfflineFragmentHeader(packet))
	packet.MatchedFilterIds = []string{"unattributed"}
	require.ErrorContains(t, validateOfflineFragmentHeader(packet), "inherited selection")
	packet.DirectMatchedFilterIds = []string{"unattributed"}
	require.NoError(t, validateOfflineFragmentHeader(packet))
	packet.InheritedMatchedFilterIds = []string{"inherited"}
	require.ErrorContains(t, validateOfflineFragmentHeader(packet), "inherited selection")
}

func TestDurableFragmentWireBoundsBeforeDecode(t *testing.T) {
	packetTag := protowire.AppendTag(nil, OfflineFragmentOriginalsFieldNumber, protowire.BytesType)
	encode := func(packet []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
	}
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	group := append([]byte(nil), version...)
	for range constants.MaxIPFragmentRecords {
		group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), nil)
	}
	packet := protowire.AppendBytes(append([]byte(nil), packetTag...), group)
	require.NoError(t, ValidateDurableOfflineBatchWire(encode(packet), OfflineProvenanceVersion, FragmentOriginalsVersion))
	require.ErrorIs(t, ValidateDurableOfflineBatchWire(encode(packet), 0, FragmentOriginalsVersion), ErrFragmentOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurableOfflineBatchWire(encode(packet), OfflineProvenanceVersion, 0), ErrFragmentOriginalsUnsupported)
	doubled := protowire.AppendBytes(append(packet, packetTag...), version)
	require.ErrorContains(t, ValidateDurableOfflineBatchWire(encode(doubled), OfflineProvenanceVersion, FragmentOriginalsVersion), "duplicate")
	group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), nil)
	tooMany := protowire.AppendBytes(packetTag, group)
	require.Error(t, ValidateDurableOfflineBatchWire(encode(tooMany), OfflineProvenanceVersion, FragmentOriginalsVersion))
}
