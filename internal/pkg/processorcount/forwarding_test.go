package processorcount

import (
	"math"
	"sync"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestForwardingCountersIndependentBoundariesAndStickyMarkers(t *testing.T) {
	for _, test := range []struct {
		name   string
		record func(*ForwardingCountersOwner, uint64)
		value  func(*management.ForwardingCounters) uint64
		marked func(*management.ForwardingCounters) bool
	}{
		{"batch attempts", func(o *ForwardingCountersOwner, n uint64) { o.RecordPacketDrops(n, 0) }, (*management.ForwardingCounters).GetDroppedBatchAttempts, (*management.ForwardingCounters).GetDroppedBatchAttemptsSaturated},
		{"packet products", func(o *ForwardingCountersOwner, n uint64) { o.RecordPacketDrops(0, n) }, (*management.ForwardingCounters).GetDroppedPacketProducts, (*management.ForwardingCounters).GetDroppedPacketProductsSaturated},
		{"capture events", func(o *ForwardingCountersOwner, n uint64) { o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, n) }, (*management.ForwardingCounters).GetCaptureEventLossObservations, (*management.ForwardingCounters).GetCaptureEventLossSaturated},
		{"analysis events", func(o *ForwardingCountersOwner, n uint64) { o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_ANALYSIS, n) }, (*management.ForwardingCounters).GetAnalysisEventLossObservations, (*management.ForwardingCounters).GetAnalysisEventLossSaturated},
		{"queue events", func(o *ForwardingCountersOwner, n uint64) { o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_BUFFER, n) }, (*management.ForwardingCounters).GetQueueEventLossObservations, (*management.ForwardingCounters).GetQueueEventLossSaturated},
		{"unsupported events", func(o *ForwardingCountersOwner, n uint64) {
			o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, n)
		}, (*management.ForwardingCounters).GetUnsupportedEventLossObservations, (*management.ForwardingCounters).GetUnsupportedEventLossSaturated},
		{"transport events", func(o *ForwardingCountersOwner, n uint64) {
			o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_TRANSPORT, n)
		}, (*management.ForwardingCounters).GetTransportEventLossObservations, (*management.ForwardingCounters).GetTransportEventLossSaturated},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := NewForwardingCounters()
			initial := o.Snapshot()
			require.True(t, ValidForwarding(initial))
			test.record(o, math.MaxUint64)
			exact := o.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), test.value(exact))
			require.False(t, test.marked(exact))
			test.record(o, 0)
			require.True(t, proto.Equal(exact, o.Snapshot()), "zero does not mark an exact maximum")
			test.record(o, 1)
			test.record(o, 0)
			overflow := o.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), test.value(overflow))
			require.True(t, test.marked(overflow))
			require.Equal(t, initial.CounterEpoch, overflow.CounterEpoch)
			marked := 0
			for _, flag := range o.saturated {
				if flag {
					marked++
				}
			}
			require.Equal(t, 1, marked, "an overflow cannot mark a different unit")
			overflow.CounterEpoch = "changed"
			require.Equal(t, initial.CounterEpoch, o.Snapshot().CounterEpoch)
		})
	}
}

func TestForwardingCountersUnknownKindsAndZeroOwner(t *testing.T) {
	var o ForwardingCountersOwner
	before := o.Snapshot()
	require.False(t, ValidForwarding(before))
	o.RecordEventLoss(eventsv1.LossKind(-1), math.MaxUint64)
	o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_UNSPECIFIED, math.MaxUint64)
	require.True(t, proto.Equal(before, o.Snapshot()))
	o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_DISPATCH, 1)
	o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_BUFFER, 2)
	require.EqualValues(t, 3, o.Snapshot().QueueEventLossObservations)
	require.Empty(t, o.Snapshot().CounterEpoch, "recording and reads do not fabricate an epoch")
	require.NotEqual(t, NewForwardingCounters().Snapshot().CounterEpoch, NewForwardingCounters().Snapshot().CounterEpoch)
}

func TestForwardingCountersConcurrentDetachedPairSnapshots(t *testing.T) {
	o := NewForwardingCounters()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				o.RecordPacketDrops(1, 3)
				o.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, 1)
			}
		})
	}
	for range 1000 {
		s := o.Snapshot()
		require.Equal(t, s.DroppedBatchAttempts*3, s.DroppedPacketProducts)
		require.False(t, s.DroppedBatchAttemptsSaturated)
		require.False(t, s.DroppedPacketProductsSaturated)
		s.DroppedPacketProducts = 0
	}
	wg.Wait()
	s := o.Snapshot()
	require.EqualValues(t, 8000, s.DroppedBatchAttempts)
	require.EqualValues(t, 24000, s.DroppedPacketProducts)
	require.EqualValues(t, 8000, s.CaptureEventLossObservations)
}
