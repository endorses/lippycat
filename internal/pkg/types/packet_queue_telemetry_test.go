package types

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPacketQueueHunterSnapshotsOwnNestedKnownFields(t *testing.T) {
	require.Nil(t, ClonePacketQueueTelemetry(nil))
	source := []HunterInfo{{PacketQueues: &data.PacketQueueTelemetry{Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture", RegularLen: 0}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ReservedBytes: 7}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward", ReservedBytes: 7}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch", Len: 2}}}}
	source[0].PacketQueues.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 7})
	copy := CloneHunterTelemetrySnapshots(source)
	source[0].PacketQueues.Capture.OwnerEpoch = "mutated"
	source[0].PacketQueues.InputPayload.ReservedBytes = 99
	source[0].PacketQueues.ForwardingPayload.ReservedBytes = 99
	source[0].PacketQueues.BatchQueue.Len = 99
	require.EqualValues(t, 99, copy[0].PacketQueues.Version)
	require.Empty(t, copy[0].PacketQueues.ProtoReflect().GetUnknown())
	require.Equal(t, "capture", copy[0].PacketQueues.Capture.OwnerEpoch)
	require.EqualValues(t, 7, copy[0].PacketQueues.InputPayload.ReservedBytes)
	require.EqualValues(t, 7, copy[0].PacketQueues.ForwardingPayload.ReservedBytes)
	require.EqualValues(t, 2, copy[0].PacketQueues.BatchQueue.Len)
}
