//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func retiredBuffer(t *testing.T, count int) *capture.PacketBuffer {
	t.Helper()
	b, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 8, SIPCapacity: 8, OutputCapacity: 8})
	require.NoError(t, err)
	for range count {
		require.True(t, b.Send(capture.PacketInfo{}))
	}
	b.Close()
	_, err = b.DiscardClosedOutput()
	require.NoError(t, err)
	require.EqualValues(t, count, b.Snapshot().RetiredPacketProducts)
	return b
}
func TestCaptureRetirementAccumulatesAcrossReplacementAndIndependentDequeuedRetirement(t *testing.T) {
	c := New()
	first, second := retiredBuffer(t, 3), retiredBuffer(t, 2)
	var current atomic.Pointer[capture.PacketBuffer]
	current.Store(first)
	before := c.ToProto(0)
	require.NotNil(t, before.CaptureQueueRetiredPacketProducts)
	require.Zero(t, before.GetCaptureQueueRetiredPacketProducts())
	require.EqualValues(t, 3, c.ObserveCaptureBuffer(current.Load).RetiredPacketProducts)
	current.Store(second)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				c.ObserveCaptureBuffer(current.Load)
			}
		})
	}
	workers.Wait()
	c.IncrementCaptureQueueRetiredPacketProducts(1)
	current.Store(nil)
	require.EqualValues(t, 6, c.ObserveCaptureBuffer(current.Load).RetiredPacketProducts)
	snapshot := c.ToProto(0)
	require.EqualValues(t, 6, snapshot.GetCaptureQueueRetiredPacketProducts())
	require.Zero(t, snapshot.PacketsDropped)
	require.Zero(t, snapshot.GetRetirementDiscards())
	require.Zero(t, snapshot.GetBatchQueueRefusedPacketProducts())
	require.Zero(t, before.GetCaptureQueueRetiredPacketProducts())
	*snapshot.CaptureQueueRetiredPacketProducts = 100
	require.EqualValues(t, 6, c.GetCaptureQueueRetiredPacketProducts())
	c.IncrementCaptureQueueRetiredPacketProducts(math.MaxUint64)
	require.Equal(t, uint64(math.MaxUint64), c.ToProto(0).GetCaptureQueueRetiredPacketProducts())
	require.True(t, c.ToProto(0).GetCountersSaturated())
}

func TestDroppedCaptureQueueRetirementPreservesPairedSnapshotAndOverflow(t *testing.T) {
	c := New()
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for range 1024 {
				c.RecordDroppedCaptureQueueRetirement(1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.CaptureQueueRetired, s.PostCaptureDropped)
		require.Equal(t, s.PostCaptureDropped, s.Dropped)
	}
	writers.Wait()
	c.RecordDroppedCaptureQueueRetirement(math.MaxUint64 - 4096)
	exact := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.GetCaptureQueueRetiredPacketProducts())
	require.Equal(t, exact.GetCaptureQueueRetiredPacketProducts(), exact.PacketsDropped)
	require.Zero(t, exact.GetRetirementDiscards())
	require.False(t, exact.GetCountersSaturated())
	c.RecordDroppedCaptureQueueRetirement(1)
	s := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), s.CaptureQueueRetired)
	require.Equal(t, s.CaptureQueueRetired, s.PostCaptureDropped)
	require.True(t, s.Saturated)
}

func TestCaptureQueueGatePresenceAndSaturation(t *testing.T) {
	c := New()
	status := c.ToProto(0)
	require.Nil(t, status.CaptureQueueDestinationRefusedPacketProducts)
	require.Nil(t, status.CaptureQueueShutdownRefusedPacketProducts)
	c.EnableCaptureQueueGateCounters()
	status = c.ToProto(0)
	require.Nil(t, status.CaptureQueueDestinationRefusedPacketProducts)
	require.NotNil(t, status.CaptureQueueShutdownRefusedPacketProducts)
	require.Zero(t, status.GetCaptureQueueShutdownRefusedPacketProducts())
	c.EnableRawDestinationRefusalCounters()
	require.NotNil(t, c.ToProto(0).CaptureQueueDestinationRefusedPacketProducts)
	c.captureQueueRetired.Store(math.MaxUint64 - 1)
	c.captureQueueDestinationRefused.Store(math.MaxUint64 - 1)
	c.RecordCaptureQueueGateRefusal(false)
	atLimit := c.ToProto(0)
	require.False(t, atLimit.GetCountersSaturated())
	require.EqualValues(t, uint64(math.MaxUint64), atLimit.GetCaptureQueueRetiredPacketProducts())
	require.Equal(t, atLimit.GetCaptureQueueRetiredPacketProducts(), atLimit.GetCaptureQueueDestinationRefusedPacketProducts())
	c.RecordCaptureQueueGateRefusal(false)
	c.RecordCaptureQueueGateRefusal(true)
	c.EnableCaptureQueueGateCounters()
	s := c.ToProto(0)
	require.True(t, s.GetCountersSaturated())
	require.Equal(t, atLimit.CounterEpoch, s.CounterEpoch)
	require.Equal(t, atLimit.GetCaptureQueueDestinationRefusedPacketProducts(), s.GetCaptureQueueDestinationRefusedPacketProducts())
	require.EqualValues(t, 1, s.GetCaptureQueueShutdownRefusedPacketProducts())
	require.Zero(t, atLimit.GetCaptureQueueShutdownRefusedPacketProducts())
	require.Zero(t, s.PacketsDropped)
	require.Zero(t, s.BatchChannelDrops)
}

func TestCaptureQueueGateSubsetsShareAggregateSnapshot(t *testing.T) {
	c := New()
	c.EnableCaptureQueueGateCounters()
	c.EnableRawDestinationRefusalCounters()
	var writers sync.WaitGroup
	for _, shutdown := range []bool{false, true} {
		writers.Go(func() {
			for range 1024 {
				c.RecordCaptureQueueGateRefusal(shutdown)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.CaptureQueueRetired, s.CaptureQueueDestinationRefusedPacketProducts+s.CaptureQueueShutdownRefusedPacketProducts)
		require.Zero(t, s.Dropped)
	}
	writers.Wait()
	s := c.CounterSnapshot()
	require.EqualValues(t, 2048, s.CaptureQueueRetired)
	require.EqualValues(t, 1024, s.CaptureQueueDestinationRefusedPacketProducts)
	require.EqualValues(t, 1024, s.CaptureQueueShutdownRefusedPacketProducts)
}
