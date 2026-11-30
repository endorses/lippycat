//go:build processor || tap || all

package processor

import (
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestRawReceiverCountersExactMaximumAndIndependentOverflow(t *testing.T) {
	c := rawReceiverCounters{epoch: "receiver-test"}
	stats := func() *management.RawPacketStatus {
		raw := &management.RawPacketStatus{}
		c.publishReceiverCounters(raw)
		r := raw.GetReceiver()
		require.EqualValues(t, 1, r.GetVersion())
		require.Equal(t, c.epoch, r.GetCounterEpoch())
		require.Equal(t, raw.Replayed, r.CheckpointedPacketProducts)
		require.Equal(t, raw.Duplicates, r.DuplicatePacketProducts)
		require.Equal(t, raw.Late, r.LatePacketObservations)
		return raw
	}
	start := stats()
	metrics := []*rawReceiverMetric{&c.replayed, &c.duplicates, &c.late}
	for _, metric := range metrics {
		c.record(metric, math.MaxUint64)
		c.record(metric, 0)
	}
	exact := stats().Receiver
	require.EqualValues(t, uint64(math.MaxUint64), exact.CheckpointedPacketProducts)
	require.Equal(t, exact.CheckpointedPacketProducts, exact.DuplicatePacketProducts)
	require.Equal(t, exact.CheckpointedPacketProducts, exact.LatePacketObservations)
	require.False(t, exact.CheckpointedSaturated)
	require.False(t, exact.DuplicatesSaturated)
	require.False(t, exact.LateSaturated)
	for index, metric := range metrics {
		c.record(metric, 1)
		c.record(metric, 0)
		r := stats().Receiver
		require.Equal(t, uint64(math.MaxUint64), r.CheckpointedPacketProducts)
		require.Equal(t, r.CheckpointedPacketProducts, r.DuplicatePacketProducts)
		require.Equal(t, r.CheckpointedPacketProducts, r.LatePacketObservations)
		require.True(t, r.CheckpointedSaturated)
		require.Equal(t, index >= 1, r.DuplicatesSaturated)
		require.Equal(t, index >= 2, r.LateSaturated)
	}
	require.Zero(t, start.Receiver.CheckpointedPacketProducts, "prior reports are detached")
	require.False(t, exact.LateSaturated)
	var uninitialized rawReceiverCounters
	legacy := &management.RawPacketStatus{}
	uninitialized.record(&uninitialized.duplicates, 4)
	uninitialized.publishReceiverCounters(legacy)
	require.Nil(t, legacy.Receiver, "a status read never creates a lifetime")
	require.EqualValues(t, 4, legacy.Duplicates)
}

func TestRawReceiverCountersConcurrentSnapshots(t *testing.T) {
	c := rawReceiverCounters{epoch: "receiver"}
	metrics := []*rawReceiverMetric{&c.replayed, &c.duplicates, &c.late}
	var wg sync.WaitGroup
	for _, metric := range metrics {
		wg.Go(func() {
			for range 300 {
				c.record(metric, 1)
			}
		})
	}
	for range 300 {
		status := &management.RawPacketStatus{}
		c.publishReceiverCounters(status)
		require.Equal(t, status.Replayed, status.Receiver.CheckpointedPacketProducts)
		require.Equal(t, status.Duplicates, status.Receiver.DuplicatePacketProducts)
		require.Equal(t, status.Late, status.Receiver.LatePacketObservations)
	}
	wg.Wait()
	status := &management.RawPacketStatus{}
	c.publishReceiverCounters(status)
	require.EqualValues(t, 300, status.Replayed)
	require.EqualValues(t, 300, status.Duplicates)
	require.EqualValues(t, 300, status.Late)
}
