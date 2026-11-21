//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestObservedBoundaryCounterUnitsLifetimeAndSaturation(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.NotNil(t, initial.ObservedCaptureBoundaryRefusedAttempts)
	require.Zero(t, initial.GetObservedCaptureBoundaryRefusedAttempts())
	c.IncrementDropped(7)
	c.IncrementRetirementDiscards(2)
	c.RecordObservedCaptureBoundaryRefusedAttempts(3)
	s := c.ToProto(0)
	require.EqualValues(t, 3, s.GetObservedCaptureBoundaryRefusedAttempts())
	require.EqualValues(t, 10, s.BatchChannelDrops)
	require.EqualValues(t, 12, s.PacketsDropped, "call-attempt subset must not be added again")
	require.Zero(t, initial.GetObservedCaptureBoundaryRefusedAttempts())
	*s.ObservedCaptureBoundaryRefusedAttempts = 99
	require.EqualValues(t, 3, c.CounterSnapshot().ObservedCaptureBoundaryRefusedAttempts)

	c = New()
	c.RecordObservedCaptureBoundaryRefusedAttempts(math.MaxUint64)
	exact := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.GetObservedCaptureBoundaryRefusedAttempts())
	require.False(t, exact.GetCountersSaturated())
	c.RecordObservedCaptureBoundaryRefusedAttempts(0)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordObservedCaptureBoundaryRefusedAttempts(1)
	overflow := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), overflow.GetObservedCaptureBoundaryRefusedAttempts())
	require.Equal(t, uint64(math.MaxUint64), overflow.BatchChannelDrops)
	require.True(t, overflow.GetCountersSaturated())
	c.RecordObservedCaptureBoundaryRefusedAttempts(0)
	require.True(t, c.ToProto(0).GetCountersSaturated())
	require.Equal(t, exact.CounterEpoch, overflow.CounterEpoch)
	require.NotEqual(t, overflow.CounterEpoch, New().ToProto(0).CounterEpoch)
}

func TestObservedBoundaryCounterConcurrentPairedSnapshots(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				c.RecordObservedCaptureBoundaryRefusedAttempts(1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.ObservedCaptureBoundaryRefusedAttempts, s.PostCaptureDropped)
		heartbeat := c.ToProto(0)
		require.Equal(t, heartbeat.GetObservedCaptureBoundaryRefusedAttempts(), heartbeat.BatchChannelDrops)
	}
	wg.Wait()
	require.EqualValues(t, 4000, c.GetObservedCaptureBoundaryRefusedAttempts())
	c.observedCaptureBoundaryRefusedAttempts.Store(math.MaxUint64 - 2)
	c.packetsDropped.Store(math.MaxUint64 - 2)
	for range 8 {
		wg.Go(func() { c.RecordObservedCaptureBoundaryRefusedAttempts(1) })
	}
	wg.Wait()
	s := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), s.ObservedCaptureBoundaryRefusedAttempts)
	require.Equal(t, s.ObservedCaptureBoundaryRefusedAttempts, s.PostCaptureDropped)
	require.True(t, s.Saturated)
}
