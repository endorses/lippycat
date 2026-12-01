package packetwire

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestDurableLiveFragmentBoundsAndIndependentProfiles(t *testing.T) {
	packet := &data.CapturedPacket{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1, InterfaceName: "eth0",
		LiveFragmentOriginals: &data.LiveFragmentOriginals{Version: 1, CaptureEpoch: "native", PolicyGeneration: 1, OriginalLinkType: 1,
			Records: []*data.OfflineFragmentRecord{{Data: []byte{2}, Capture: &data.OfflineCaptureInfo{CaptureLength: 1, OriginalLength: 1}}},
		},
	}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	require.NoError(t, ValidateDurablePacketBatchHeaders(batch, 0, 0, 1))
	require.Error(t, ValidateDurablePacketBatch(batch, 0, 0, 1), "committed records require assigned origin identity")
	batch.HunterId = "edge"
	require.NoError(t, ValidateDurablePacketBatch(batch, 0, 0, 1))
	require.NoError(t, ValidateDurablePacketBatch(batch, 1, 1, 1))
	require.ErrorIs(t, ValidateDurablePacketBatch(batch, 1, 1, 0), ErrLiveFragmentOriginalsUnsupported)
	encoded, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.NoError(t, ValidateDurablePacketBatchWire(encoded, 0, 0, 1))
	require.NoError(t, ValidateDurablePacketBatchWire(encoded, 1, 1, 1))
	require.ErrorIs(t, ValidateDurablePacketBatchWire(encoded, 1, 1, 0), ErrLiveFragmentOriginalsUnsupported)

	file := &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}}
	for _, mixed := range [][]*data.CapturedPacket{{file, packet}, {packet, file}} {
		other := &data.PacketBatch{HunterId: "edge", Packets: mixed}
		mixedWire, err := proto.Marshal(other)
		require.NoError(t, err)
		require.Error(t, ValidateDurablePacketBatchWire(mixedWire, 1, 1, 1))
		require.Error(t, ValidateDurablePacketBatchHeaders(other, 1, 1, 1))
	}
	fileWire, err := proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{file}})
	require.NoError(t, err)
	require.ErrorIs(t, ValidateDurablePacketBatchWire(fileWire, 0, 0, 1), ErrOfflineProvenanceUnsupported)
	require.NoError(t, ValidateDurablePacketBatchWire(fileWire, 1, 0, 1))

	duplicate := proto.CloneOf(packet)
	duplicate.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, LiveFragmentOriginalsFieldNumber, protowire.BytesType), nil))
	doubleWire, err := proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{duplicate}})
	require.NoError(t, err)
	require.ErrorContains(t, ValidateDurablePacketBatchWire(doubleWire, 0, 0, 1), "duplicate")
	for len(packet.LiveFragmentOriginals.Records) <= constants.MaxIPFragmentRecords {
		packet.LiveFragmentOriginals.Records = append(packet.LiveFragmentOriginals.Records, &data.OfflineFragmentRecord{})
	}
	oversized, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.Error(t, ValidateDurablePacketBatchWire(oversized, 0, 0, 1))
}

func TestDurableOfflineTCPBoundsAndProfileCollision(t *testing.T) {
	tcp := &data.CapturedPacket{OfflineTcpOriginals: &data.OfflineTCPOriginals{Version: OfflineTCPOriginalsVersion,
		Records: []*data.OfflineTCPRecord{{Data: []byte{1}}},
	}}
	encode := func(packets ...*data.CapturedPacket) []byte {
		t.Helper()
		wire, err := proto.Marshal(&data.PacketBatch{Packets: packets})
		require.NoError(t, err)
		return wire
	}
	file, ip, live, tcpVersion := OfflineProvenanceVersion, FragmentOriginalsVersion, LiveFragmentOriginalsVersion, OfflineTCPOriginalsVersion
	plain := &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}}
	require.NoError(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(plain, tcp), file, ip, live, tcpVersion))
	require.ErrorIs(t, ValidateDurablePacketBatchWire(encode(tcp), file, ip, live), ErrOfflineTCPOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp), 0, 0, live, tcpVersion), ErrOfflineTCPOriginalsUnsupported)

	for _, other := range []*data.CapturedPacket{
		{OfflineFragmentOriginals: &data.OfflineFragmentOriginals{}},
		{LiveFragmentOriginals: &data.LiveFragmentOriginals{}},
		{LiveTcpOriginals: &data.LiveTCPOriginals{}},
	} {
		require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp, other), file, ip, live, tcpVersion))
		require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(other, tcp), file, ip, live, tcpVersion))
	}
	duplicate := proto.CloneOf(tcp)
	duplicate.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, OfflineTCPOriginalsFieldNumber, protowire.BytesType), nil))
	require.ErrorContains(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(duplicate), file, ip, live, tcpVersion), "duplicate")
	tcp.OfflineTcpOriginals.Records = make([]*data.OfflineTCPRecord, MaxOfflineTCPOriginalRecords+1)
	require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp), file, ip, live, tcpVersion))
}
