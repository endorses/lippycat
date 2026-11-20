//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSelectionRevalidationCounterMeasuredDetachedAndSaturating(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.NotNil(t, initial.SelectionRevalidationRejectedPacketProducts)
	require.Zero(t, initial.GetSelectionRevalidationRejectedPacketProducts())
	c.IncrementDropped(7)
	c.IncrementRetirementDiscards(2)
	c.RecordSelectionRevalidationRejectedPacketProducts(3)
	s := c.ToProto(0)
	require.EqualValues(t, 3, s.GetSelectionRevalidationRejectedPacketProducts())
	require.EqualValues(t, 10, s.BatchChannelDrops)
	require.EqualValues(t, 12, s.PacketsDropped, "selection is a subset, not another additive loss stage")
	require.Zero(t, initial.GetSelectionRevalidationRejectedPacketProducts())
	*s.SelectionRevalidationRejectedPacketProducts = 999
	require.EqualValues(t, 3, c.CounterSnapshot().SelectionRevalidationRejected)

	c = New()
	c.RecordSelectionRevalidationRejectedPacketProducts(math.MaxUint64)
	exact := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.GetSelectionRevalidationRejectedPacketProducts())
	require.False(t, exact.GetCountersSaturated(), "exact maximum is still exact")
	c.RecordSelectionRevalidationRejectedPacketProducts(1)
	overflow := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), overflow.GetSelectionRevalidationRejectedPacketProducts())
	require.Equal(t, uint64(math.MaxUint64), overflow.BatchChannelDrops)
	require.True(t, overflow.GetCountersSaturated())
	require.Equal(t, exact.CounterEpoch, overflow.CounterEpoch)
	c.RecordSelectionRevalidationRejectedPacketProducts(0)
	require.True(t, c.ToProto(0).GetCountersSaturated())
	require.NotEqual(t, overflow.CounterEpoch, New().ToProto(0).CounterEpoch)
}

func TestSelectionRevalidationCounterSnapshotBarrierAndConcurrentOverflow(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				c.RecordSelectionRevalidationRejectedPacketProducts(1)
			}
		}()
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.SelectionRevalidationRejected, s.PostCaptureDropped, "both fields belong to one collector observation")
	}
	wg.Wait()
	require.EqualValues(t, 4000, c.CounterSnapshot().SelectionRevalidationRejected)
	c.selectionRevalidationRejectedPacketProducts.Store(math.MaxUint64 - 2)
	c.packetsDropped.Store(math.MaxUint64 - 2)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); c.RecordSelectionRevalidationRejectedPacketProducts(1) }()
	}
	wg.Wait()
	s := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), s.SelectionRevalidationRejected)
	require.Equal(t, s.SelectionRevalidationRejected, s.PostCaptureDropped)
	require.True(t, s.Saturated)
}
