//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRawDestinationRefusalCollectorLifetime(t *testing.T) {
	c := New()
	c.RecordRawDestinationRefusedPacketProducts(3)
	require.Nil(t, c.ToProto(0).RawDestinationRefusedPacketProducts)
	c.EnableRawDestinationRefusalCounters()
	initial := c.ToProto(0)
	require.NotNil(t, initial.RawDestinationRefusedPacketProducts)
	require.Zero(t, initial.GetRawDestinationRefusedPacketProducts())

	c.IncrementDropped(2)
	c.IncrementForwarded(7)
	c.IncrementRetirementDiscards(1)
	c.RecordRawDestinationRefusedPacketProducts(math.MaxUint64)
	require.False(t, c.ToProto(0).GetCountersSaturated(), "an exact maximum is representable")
	c.RecordRawDestinationRefusedPacketProducts(1)
	c.EnableRawDestinationRefusalCounters()
	c.RecordRawDestinationRefusedPacketProducts(0)
	saturated := c.ToProto(0)
	require.Equal(t, initial.CounterEpoch, saturated.CounterEpoch)
	require.True(t, saturated.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), saturated.GetRawDestinationRefusedPacketProducts())
	require.EqualValues(t, 3, saturated.GetPacketsDropped())
	require.EqualValues(t, 2, saturated.GetBatchChannelDrops())
	require.EqualValues(t, 7, saturated.GetPacketsForwarded())
	require.EqualValues(t, 1, saturated.GetRetirementDiscards())
	require.Zero(t, initial.GetRawDestinationRefusedPacketProducts())
	require.False(t, initial.GetCountersSaturated())
	*saturated.RawDestinationRefusedPacketProducts = 0
	require.Equal(t, uint64(math.MaxUint64), c.CounterSnapshot().RawDestinationRefusedPacketProducts)
	next := New().ToProto(0)
	require.NotEqual(t, saturated.CounterEpoch, next.CounterEpoch)
	require.Nil(t, next.RawDestinationRefusedPacketProducts)
	require.False(t, next.GetCountersSaturated())
}

func TestRawDestinationRefusalConcurrentSnapshots(t *testing.T) {
	c := New()
	c.EnableRawDestinationRefusalCounters()
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for range 1000 {
				c.RecordRawDestinationRefusedPacketProducts(1)
			}
		})
	}
	var previous uint64
	for range 200 {
		snapshot := c.CounterSnapshot()
		require.True(t, snapshot.RawDestinationRefusedPacketProductsKnown)
		require.GreaterOrEqual(t, snapshot.RawDestinationRefusedPacketProducts, previous)
		require.Zero(t, snapshot.Dropped)
		require.Zero(t, snapshot.Forwarded)
		previous = snapshot.RawDestinationRefusedPacketProducts
	}
	writers.Wait()
	require.EqualValues(t, 4000, c.ToProto(0).GetRawDestinationRefusedPacketProducts())
}

func TestSelectedPacketProductsHaveAnIndependentValueInTheSourceEpoch(t *testing.T) {
	c := New()
	c.RecordSelectedPacketProducts(3)
	require.Nil(t, c.ToProto(0).SelectedPacketProducts)
	c.EnableSelectionCounters()
	initial := c.ToProto(0)
	require.NotNil(t, initial.SelectedPacketProducts)
	require.Zero(t, initial.GetSelectedPacketProducts())
	c.RecordSelectedPacketProducts(math.MaxUint64)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordSelectedPacketProducts(1)
	c.EnableSelectionCounters()
	after := c.ToProto(0)
	require.Equal(t, initial.CounterEpoch, after.CounterEpoch)
	require.EqualValues(t, uint64(math.MaxUint64), after.GetSelectedPacketProducts())
	require.True(t, after.GetCountersSaturated())
	require.Zero(t, after.GetPacketsCaptured())
	require.Zero(t, after.GetPacketsMatched())
	require.Zero(t, after.GetPacketsForwarded())
	require.Zero(t, after.GetPacketsDropped())
	require.Zero(t, initial.GetSelectedPacketProducts())
}
