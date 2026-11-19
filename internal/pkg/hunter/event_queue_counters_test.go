//go:build hunter || all

package hunter

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
)

func TestEventQueueObservationPreservesCountsAcrossDispatcherReplacement(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	first, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	require.False(t, first.Enqueue(events.NewDNSEvent(events.Envelope{})))
	h.eventDispatcher = first
	h.sampleEventQueueLosses()
	h.sampleEventQueueLosses()
	require.EqualValues(t, 1, h.statsCollector.CounterSnapshot().QueueLoss)
	second, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	require.False(t, second.Enqueue(events.NewDNSEvent(events.Envelope{})))
	h.eventDispatcher = second
	h.sampleEventQueueLosses()
	h.sampleEventQueueLosses()
	snapshot := h.statsCollector.CounterSnapshot()
	require.EqualValues(t, 2, snapshot.QueueLoss)
	require.False(t, snapshot.Saturated)
}

func TestEventQueueObservationSaturatesSumAndRetainsEpoch(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	epoch, _ := h.statsCollector.CounterMetadata()
	observeEventQueueSnapshot(h, dispatcher, events.Stats{Dropped: math.MaxUint64 - 1, SinkDropped: 1})
	before := h.statsCollector.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), before.QueueLoss)
	require.False(t, before.Saturated, "an exactly representable maximum is not an overflow")
	observeEventQueueSnapshot(h, dispatcher, events.Stats{Dropped: math.MaxUint64, SinkDropped: 1})
	after := h.statsCollector.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), after.QueueLosses)
	require.True(t, after.GetCountersSaturated())
	require.Equal(t, epoch, after.CounterEpoch)
	// A replacement has a fresh delta baseline, never a reset of history.
	replacement, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	observeEventQueueSnapshot(h, replacement, events.Stats{Dropped: 3})
	require.Equal(t, uint64(math.MaxUint64), h.statsCollector.CounterSnapshot().QueueLoss)
	require.True(t, h.statsCollector.CounterSnapshot().Saturated)
}

func TestEventQueueObservationCarriesOwnerSaturationWithoutInventingLoss(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	observeEventQueueSnapshot(h, dispatcher, events.Stats{CountersSaturated: true})
	snapshot := h.statsCollector.CounterSnapshot()
	require.True(t, snapshot.Saturated)
	require.Zero(t, snapshot.QueueLoss, "enqueue/fanout/error overflow does not manufacture final event loss")
	observeEventQueueSnapshot(h, dispatcher, events.Stats{})
	require.True(t, h.statsCollector.CounterSnapshot().Saturated)
}

func observeEventQueueSnapshot(h *Hunter, dispatcher *events.Dispatcher, snapshot events.Stats) {
	h.eventLossMu.Lock()
	defer h.eventLossMu.Unlock()
	h.observeEventQueueLossesLocked(dispatcher, snapshot)
}

func TestDelayedEventFinalizerCannotRecountRetiredDispatcher(t *testing.T) {
	h := &Hunter{statsCollector: stats.New()}
	var delayed *events.Dispatcher
	for count := 1; count <= 3; count++ {
		next, err := events.NewDispatcher(events.Config{QueueSize: 1})
		require.NoError(t, err)
		for range count {
			require.False(t, next.Enqueue(events.NewDNSEvent(events.Envelope{})))
		}
		h.eventMu.Lock()
		h.sampleEventQueueLossesLocked(h.eventDispatcher)
		h.eventDispatcher = next
		h.eventMu.Unlock()
		h.sampleEventQueueLosses()
		if delayed == nil {
			delayed = next
		}
	}
	require.EqualValues(t, 6, h.statsCollector.CounterSnapshot().QueueLoss)
	h.sampleEventQueueLossesIfCurrent(delayed)
	require.EqualValues(t, 6, h.statsCollector.CounterSnapshot().QueueLoss, "a late old finalizer cannot rebase a newer owner")
	h.sampleEventQueueLosses()
	require.EqualValues(t, 6, h.statsCollector.CounterSnapshot().QueueLoss)
}
