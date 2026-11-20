package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestProcessorCounterSnapshotsOwnIndependentEpochsAndFutureFields(t *testing.T) {
	require.Nil(t, ClonePacketWorkCounters(nil))
	require.Nil(t, ClonePacketReceiptCounters(nil))
	work := &management.PacketWorkCounters{Version: 99, CounterEpoch: "work", ProcessedPacketProducts: 7}
	work.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
	receipt := &management.PacketReceiptCounters{Version: 99, CounterEpoch: "registration", AcceptedPacketProducts: 9}
	clone := ClonePacketWorkCounters(work)
	receiptClone := ClonePacketReceiptCounters(receipt)
	work.ProcessedPacketProducts = 99
	receipt.AcceptedPacketProducts = 99
	require.EqualValues(t, 7, clone.ProcessedPacketProducts)
	require.EqualValues(t, 9, receiptClone.AcceptedPacketProducts)
	require.Equal(t, work.ProtoReflect().GetUnknown(), clone.ProtoReflect().GetUnknown())
	source := []HunterInfo{{CounterEpoch: "source", PacketReceiptCounters: receiptClone}}
	snapshot := CloneHunterTelemetrySnapshots(source)
	receiptClone.CounterEpoch = "changed"
	require.Equal(t, "registration", snapshot[0].PacketReceiptCounters.CounterEpoch)
	require.Equal(t, "source", snapshot[0].CounterEpoch)
}
