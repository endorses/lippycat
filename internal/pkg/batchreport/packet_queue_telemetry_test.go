package batchreport

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"testing"
)

func TestBatchReportPacketQueuesWhitelistIsDetached(t *testing.T) {
	input := &data.PacketQueueTelemetry{Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture", RegularLen: 3}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ReservedBytes: 7}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward", ReservedBytes: 7, BackingBytes: 5, CreditBytes: 2, MetadataBytes: proto.Uint64(11)}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch", Len: 1}}
	for _, m := range []interface{ ProtoReflect() protoreflect.Message }{input, input.Capture, input.InputPayload, input.ForwardingPayload, input.BatchQueue} {
		m.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 7})
	}
	original := &data.BatchStats{PacketQueues: input, CounterEpoch: "source"}
	copy := CloneStats(original)
	require.EqualValues(t, 99, copy.PacketQueues.Version)
	for _, m := range []interface{ ProtoReflect() protoreflect.Message }{copy.PacketQueues, copy.PacketQueues.Capture, copy.PacketQueues.InputPayload, copy.PacketQueues.ForwardingPayload, copy.PacketQueues.BatchQueue} {
		require.Empty(t, m.ProtoReflect().GetUnknown())
	}
	input.Capture.RegularLen = 99
	input.InputPayload.ReservedBytes = 99
	input.ForwardingPayload.BackingBytes = 99
	*input.ForwardingPayload.MetadataBytes = 99
	input.BatchQueue.Len = 99
	require.EqualValues(t, 3, copy.PacketQueues.Capture.RegularLen)
	require.EqualValues(t, 7, copy.PacketQueues.InputPayload.ReservedBytes)
	require.EqualValues(t, 5, copy.PacketQueues.ForwardingPayload.BackingBytes)
	require.EqualValues(t, 11, *copy.PacketQueues.ForwardingPayload.MetadataBytes)
	require.EqualValues(t, 1, copy.PacketQueues.BatchQueue.Len)
	copy.PacketQueues.Capture.OwnerEpoch = "changed"
	require.Equal(t, "capture", input.Capture.OwnerEpoch)
	require.Nil(t, CloneStats(&data.BatchStats{}).PacketQueues)
}
