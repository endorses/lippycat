//go:build hunter || all

package stats

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRetirementDiscardsPreserveCompatibilityWithoutBatchChannelAlias(t *testing.T) {
	collector := New()
	initial := collector.ToProto(0)
	require.NotNil(t, initial.RetirementDiscards)
	require.Zero(t, initial.GetRetirementDiscards())
	collector.IncrementDropped(3)
	collector.IncrementRetirementDiscards(2)
	batch, retirement := collector.GetDropCounts()
	require.EqualValues(t, 3, batch)
	require.EqualValues(t, 2, retirement)
	require.EqualValues(t, 5, collector.GetDropped())
	_, _, _, dropped, _ := collector.GetAll()
	require.EqualValues(t, 5, dropped)
	for range 2 {
		snapshot := collector.ToProto(0)
		require.EqualValues(t, 5, snapshot.PacketsDropped)
		require.EqualValues(t, 3, snapshot.BatchChannelDrops)
		require.EqualValues(t, 2, snapshot.GetRetirementDiscards())
	}
	require.Zero(t, initial.GetRetirementDiscards(), "previous snapshots remain detached")
	require.Zero(t, collector.GetCaptured())
	require.Zero(t, collector.GetMatched())
	require.Zero(t, collector.GetForwarded())
}

func TestDiscardStagesSaturateWithinLegacySourceSnapshot(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).ShutdownDiscardedPacketProducts)
	require.Nil(t, c.ToProto(0).ManagerRetirementDiscardedPacketProducts)
	c.EnablePacketDiscardCounters()
	before := c.ToProto(0)
	require.NotNil(t, before.ShutdownDiscardedPacketProducts)
	require.NotNil(t, before.ManagerRetirementDiscardedPacketProducts)
	c.RecordCustodyDiscard(math.MaxUint64, false)
	c.RecordRetiredProducerRefusal(1, false)
	c.RecordCustodyDiscard(2, true)
	c.RecordRetiredProducerRefusal(3, true)
	s := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), s.GetManagerRetirementDiscardedPacketProducts())
	require.EqualValues(t, 5, s.GetShutdownDiscardedPacketProducts())
	require.Equal(t, uint64(math.MaxUint64), s.GetRetirementDiscards())
	require.EqualValues(t, 4, s.BatchChannelDrops)
	require.Equal(t, uint64(math.MaxUint64), s.PacketsDropped)
	require.True(t, s.GetCountersSaturated())
	require.False(t, before.GetCountersSaturated())
}

func TestUnassignedShutdownDiscardSaturatesWithoutChangingLegacyTotals(t *testing.T) {
	c := New()
	c.EnablePacketDiscardCounters()
	before := c.ToProto(0)
	c.RecordUnassignedShutdownDiscard(math.MaxUint64)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordUnassignedShutdownDiscard(1)
	after := c.ToProto(0)
	require.Equal(t, before.GetCounterEpoch(), after.GetCounterEpoch())
	require.Zero(t, before.GetShutdownDiscardedPacketProducts())
	require.Equal(t, uint64(math.MaxUint64), after.GetShutdownDiscardedPacketProducts())
	require.True(t, after.GetCountersSaturated())
	require.Zero(t, after.GetBatchChannelDrops())
	require.Zero(t, after.GetRetirementDiscards())
	require.Zero(t, after.GetPacketsDropped())
	require.Zero(t, after.GetManagerRetirementDiscardedPacketProducts())
}

func TestBestEffortDiskRetirementUnknownRecordsSaturateIndependently(t *testing.T) {
	c := New()
	require.False(t, c.CounterSnapshot().BestEffortDiskRetirementDiscardsKnown)
	c.EnableBestEffortDiskRetirementCounters()
	initial := c.CounterSnapshot()
	require.True(t, initial.BestEffortDiskRetirementDiscardsKnown)
	require.Zero(t, initial.BestEffortDiskRetirementDiscardedUnknownRecords)
	require.Zero(t, initial.BestEffortDiskShutdownDiscardedUnknownRecords)
	c.RecordBestEffortDiskRetirementDiscards(2, math.MaxUint64, false)
	beforeOverflow := c.CounterSnapshot()
	require.False(t, beforeOverflow.Saturated)
	c.RecordBestEffortDiskRetirementDiscards(0, 1, false)
	c.RecordBestEffortDiskRetirementDiscards(3, 5, true)
	c.EnableBestEffortDiskRetirementCounters()
	after := c.CounterSnapshot()
	require.Equal(t, initial.Epoch, after.Epoch)
	require.True(t, after.Saturated)
	require.Equal(t, uint64(math.MaxUint64), after.BestEffortDiskRetirementDiscardedUnknownRecords)
	require.EqualValues(t, 5, after.BestEffortDiskShutdownDiscardedUnknownRecords)
	require.EqualValues(t, 2, after.ManagerRetirementDiscardedPacketProducts)
	require.EqualValues(t, 3, after.ShutdownDiscardedPacketProducts)
	require.EqualValues(t, 5, after.Dropped)
	require.EqualValues(t, 5, after.Retirement)
	require.Zero(t, after.PostCaptureDropped)
	require.False(t, after.BestEffortDiskReplayDiscardsKnown)
	require.Zero(t, after.BestEffortDiskReplayDiscardedUnknownRecords)
}
