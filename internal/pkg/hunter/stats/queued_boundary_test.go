//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQueuedBoundaryCounterPopulationLifetimeAndDetachedSnapshot(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.NotNil(t, initial.QueuedBoundaryRefusedPacketProducts)
	require.Zero(t, initial.GetQueuedBoundaryRefusedPacketProducts())
	c.IncrementDropped(7)
	c.IncrementCaptureQueueRetiredPacketProducts(2)
	c.IncrementRetirementDiscards(3)
	c.RecordSelectionRevalidationRejectedPacketProducts(5)
	c.RecordQueuedBoundaryRefusedPacketProducts(11)
	s := c.ToProto(0)
	require.EqualValues(t, 11, s.GetQueuedBoundaryRefusedPacketProducts())
	require.EqualValues(t, 23, s.BatchChannelDrops)
	require.EqualValues(t, 26, s.PacketsDropped, "the stage is a subset of legacy drops, not another additive loss")
	require.EqualValues(t, 2, s.GetCaptureQueueRetiredPacketProducts())
	require.EqualValues(t, 5, s.GetSelectionRevalidationRejectedPacketProducts())
	require.Zero(t, s.GetObservedCaptureBoundaryRefusedAttempts())
	require.Zero(t, s.GetBatchQueueRefusedPacketProducts())
	require.Zero(t, s.GetSendErrorPacketProducts())
	require.Equal(t, initial.CounterEpoch, s.CounterEpoch)
	require.Zero(t, initial.GetQueuedBoundaryRefusedPacketProducts())
	*s.QueuedBoundaryRefusedPacketProducts = 999
	require.EqualValues(t, 11, c.CounterSnapshot().QueuedBoundaryRefusedPacketProducts)
	require.NotEqual(t, initial.CounterEpoch, New().ToProto(0).CounterEpoch)
}

func TestQueuedBoundaryCounterPairedBarrierAndStickyOverflow(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				c.RecordQueuedBoundaryRefusedPacketProducts(1)
			}
		}()
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.QueuedBoundaryRefusedPacketProducts, s.PostCaptureDropped, "one observation cannot split the paired increment")
	}
	wg.Wait()
	require.EqualValues(t, 4000, c.GetQueuedBoundaryRefusedPacketProducts())

	c = New()
	c.RecordQueuedBoundaryRefusedPacketProducts(math.MaxUint64)
	exact := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.GetQueuedBoundaryRefusedPacketProducts())
	require.False(t, exact.GetCountersSaturated(), "the exact maximum remains exact")
	c.RecordQueuedBoundaryRefusedPacketProducts(0)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); c.RecordQueuedBoundaryRefusedPacketProducts(1) }()
	}
	wg.Wait()
	s := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), s.QueuedBoundaryRefusedPacketProducts)
	require.Equal(t, s.QueuedBoundaryRefusedPacketProducts, s.PostCaptureDropped)
	require.True(t, s.Saturated)
	require.Equal(t, exact.CounterEpoch, s.Epoch)
	c.RecordQueuedBoundaryRefusedPacketProducts(0)
	require.True(t, c.CounterSnapshot().Saturated)
}
