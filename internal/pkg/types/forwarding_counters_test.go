package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestForwardingCounterClonesDetachRouteAndPreserveFuture(t *testing.T) {
	require.Nil(t, CloneForwardingCounters(nil))
	require.Nil(t, CloneRouteStatus(nil))
	value := &management.ForwardingCounters{Version: 99, CounterEpoch: "forwarding", DroppedBatchAttempts: 7}
	value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
	original := &management.RouteStatus{DroppedBatches: 7, ForwardingCounters: value}
	route := CloneRouteStatus(original)
	snapshot := CloneForwardingCounters(value)
	original.DroppedBatches = 99
	value.DroppedBatchAttempts = 99
	require.EqualValues(t, 7, route.DroppedBatches)
	require.EqualValues(t, 7, route.ForwardingCounters.DroppedBatchAttempts)
	require.EqualValues(t, 7, snapshot.DroppedBatchAttempts)
	require.Equal(t, value.ProtoReflect().GetUnknown(), snapshot.ProtoReflect().GetUnknown())
}
