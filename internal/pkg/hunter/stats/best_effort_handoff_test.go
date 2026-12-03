//go:build hunter || all

package stats

import (
	"github.com/stretchr/testify/require"
	"math"
	"sync"
	"testing"
)

func TestBestEffortHandoffSourceBarrierAndLifetime(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).BestEffortHandedOffPacketProducts)
	c.IncrementForwarded(7) // Reliable ACK compatibility does not qualify Send success.
	require.Nil(t, c.ToProto(0).BestEffortHandedOffPacketProducts)
	c.EnableBestEffortHandoffCounters()
	initial := c.ToProto(0)
	require.NotNil(t, initial.BestEffortHandedOffPacketProducts)
	require.Zero(t, initial.GetBestEffortHandedOffPacketProducts())
	c.RecordBestEffortHandedOffPacketProducts(3)
	got := c.ToProto(0)
	require.EqualValues(t, 3, got.GetBestEffortHandedOffPacketProducts())
	require.EqualValues(t, 10, got.PacketsForwarded)
	require.Zero(t, got.PacketsDropped)
	*got.BestEffortHandedOffPacketProducts = 8
	require.EqualValues(t, 3, c.ToProto(0).GetBestEffortHandedOffPacketProducts())
	c.EnableBestEffortHandoffCounters()
	require.Equal(t, initial.CounterEpoch, c.ToProto(0).CounterEpoch)
	require.Nil(t, New().ToProto(0).BestEffortHandedOffPacketProducts)
	c = New()
	c.EnableBestEffortHandoffCounters()
	c.RecordBestEffortHandedOffPacketProducts(math.MaxUint64)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordBestEffortHandedOffPacketProducts(0)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordBestEffortHandedOffPacketProducts(1)
	got = c.ToProto(0)
	require.True(t, got.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), got.GetBestEffortHandedOffPacketProducts())
	require.Equal(t, got.PacketsForwarded, got.GetBestEffortHandedOffPacketProducts())
}

func TestRepresentationRefusalSourceBarrierAndSaturation(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).ForwardingRepresentationRefusedPacketProducts)
	c.EnableForwardingRepresentationCounters()
	before := c.ToProto(0)
	require.NotNil(t, before.ForwardingRepresentationRefusedPacketProducts)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				c.RecordForwardingRepresentationRefusedPacketProducts(1)
			}
		})
	}
	for range 40 {
		s := c.CounterSnapshot()
		require.Equal(t, s.PostCaptureDropped, s.ForwardingRepresentationRefusedPacketProducts)
	}
	wg.Wait()
	require.EqualValues(t, 400, c.ToProto(0).GetForwardingRepresentationRefusedPacketProducts())
	c.EnableForwardingRepresentationCounters()
	c.RecordForwardingRepresentationRefusedPacketProducts(math.MaxUint64)
	s := c.ToProto(0)
	require.Equal(t, before.CounterEpoch, s.CounterEpoch)
	require.True(t, s.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), s.GetForwardingRepresentationRefusedPacketProducts())
	require.Equal(t, s.GetForwardingRepresentationRefusedPacketProducts(), s.PacketsDropped)
	require.Zero(t, before.GetForwardingRepresentationRefusedPacketProducts())
}

func TestBestEffortHandoffConcurrentCoherentSnapshots(t *testing.T) {
	c := New()
	c.EnableBestEffortHandoffCounters()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				c.RecordBestEffortHandedOffPacketProducts(1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.Forwarded, s.BestEffortHandedOffPacketProducts)
	}
	wg.Wait()
	require.EqualValues(t, 4000, c.ToProto(0).GetBestEffortHandedOffPacketProducts())
}

func TestBestEffortPreSendDropsShareSourceBarrierAndEpoch(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.Nil(t, initial.BestEffortNoStreamPacketProducts)
	require.Nil(t, initial.BestEffortEncodingErrorPacketProducts)
	c.EnableBestEffortHandoffCounters()
	before := c.ToProto(0)
	require.NotNil(t, before.BestEffortNoStreamPacketProducts)
	require.NotNil(t, before.BestEffortEncodingErrorPacketProducts)
	var wg sync.WaitGroup
	for _, add := range []func(uint64){c.RecordBestEffortNoStreamPacketProducts, c.RecordBestEffortEncodingErrorPacketProducts} {
		wg.Go(func() {
			for range 1000 {
				add(1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.BestEffortNoStreamPacketProducts+s.BestEffortEncodingErrorPacketProducts, s.PostCaptureDropped)
	}
	wg.Wait()
	c.EnableBestEffortHandoffCounters()
	heartbeat := c.ToProto(0)
	require.EqualValues(t, 1000, heartbeat.GetBestEffortNoStreamPacketProducts())
	require.EqualValues(t, 1000, heartbeat.GetBestEffortEncodingErrorPacketProducts())
	require.EqualValues(t, 2000, heartbeat.BatchChannelDrops)
	require.Equal(t, heartbeat.BatchChannelDrops, heartbeat.PacketsDropped)
	require.Equal(t, initial.CounterEpoch, heartbeat.CounterEpoch)
	require.Zero(t, before.GetBestEffortNoStreamPacketProducts())
	require.Zero(t, before.GetBestEffortEncodingErrorPacketProducts())

	for _, kind := range []string{"no stream", "encoding error"} {
		t.Run(kind, func(t *testing.T) {
			c := New()
			c.EnableBestEffortHandoffCounters()
			add := c.RecordBestEffortNoStreamPacketProducts
			if kind == "encoding error" {
				add = c.RecordBestEffortEncodingErrorPacketProducts
			}
			add(math.MaxUint64)
			add(0)
			require.False(t, c.CounterSnapshot().Saturated)
			add(1)
			add(0)
			s := c.CounterSnapshot()
			require.True(t, s.Saturated)
			require.Equal(t, uint64(math.MaxUint64), s.PostCaptureDropped)
			require.Equal(t, s.PostCaptureDropped, s.BestEffortNoStreamPacketProducts+s.BestEffortEncodingErrorPacketProducts)
		})
	}
}

func TestDiskReplayDiscardsAvailabilityCoherenceAndSaturation(t *testing.T) {
	c := New()
	c.EnableBestEffortHandoffCounters()
	before := c.ToProto(0)
	require.Nil(t, before.BestEffortDiskReplayDiscardedPacketProducts)
	require.Nil(t, before.BestEffortDiskReplayDiscardedUnknownRecords)
	c.EnableBestEffortDiskReplayCounters()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				c.RecordBestEffortDiskReplayDiscards(2, 1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.True(t, s.BestEffortDiskReplayDiscardsKnown)
		require.Equal(t, s.BestEffortDiskReplayDiscardedPacketProducts, s.PostCaptureDropped)
		require.Equal(t, 2*s.BestEffortDiskReplayDiscardedUnknownRecords, s.PostCaptureDropped)
	}
	wg.Wait()
	c.EnableBestEffortDiskReplayCounters()
	after := c.ToProto(0)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.EqualValues(t, 800, after.BatchChannelDrops)
	require.EqualValues(t, 400, after.GetBestEffortDiskReplayDiscardedUnknownRecords())
	for _, unknown := range []bool{false, true} {
		c := New()
		c.EnableBestEffortDiskReplayCounters()
		products, records := uint64(math.MaxUint64), uint64(0)
		if unknown {
			products, records = records, products
		}
		c.RecordBestEffortDiskReplayDiscards(products, records)
		require.False(t, c.CounterSnapshot().Saturated)
		c.RecordBestEffortDiskReplayDiscards(min(products, 1), min(records, 1))
		c.RecordBestEffortDiskReplayDiscards(0, 0)
		s := c.ToProto(0)
		require.True(t, s.GetCountersSaturated())
		require.Equal(t, products, s.GetBestEffortDiskReplayDiscardedPacketProducts())
		require.Equal(t, products, s.BatchChannelDrops)
		require.Equal(t, records, s.GetBestEffortDiskReplayDiscardedUnknownRecords())
	}
}

func TestForwardingPayloadRefusalCoherentSnapshotsAndSaturation(t *testing.T) {
	c := New()
	c.EnableForwardingPayloadCounters()
	before := c.ToProto(0)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range 100 {
				c.RecordForwardingPayloadRefusal()
			}
		})
	}
	for range 50 {
		s := c.CounterSnapshot()
		require.Equal(t, s.PostCaptureDropped, s.ForwardingPayloadRefusedPacketProducts)
	}
	wg.Wait()
	require.EqualValues(t, 300, c.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
	c.forwardingPayloadRefused.Store(math.MaxUint64 - 1)
	c.packetsDropped.Store(math.MaxUint64 - 1)
	c.RecordForwardingPayloadRefusal()
	require.False(t, c.CounterSnapshot().Saturated)
	c.RecordForwardingPayloadRefusal()
	c.EnableForwardingPayloadCounters()
	after := c.ToProto(0)
	require.True(t, after.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), after.GetForwardingPayloadRefusedPacketProducts())
	require.Equal(t, after.BatchChannelDrops, after.GetForwardingPayloadRefusedPacketProducts())
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Zero(t, before.GetForwardingPayloadRefusedPacketProducts())
}

func TestMetadataCapacityRefusalPairsOnlyExistingLegacyOwners(t *testing.T) {
	c := New()
	c.EnableForwardingPayloadCounters()
	c.RecordForwardingMetadataRefusal(false)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range 100 {
				c.RecordForwardingMetadataRefusal(true)
			}
		})
	}
	for range 50 {
		s := c.CounterSnapshot()
		require.Equal(t, s.PostCaptureDropped+1, s.ForwardingMetadataRefusedPacketProducts)
	}
	wg.Wait()
	c.forwardingMetadataRefused.Store(math.MaxUint64 - 1)
	c.RecordForwardingMetadataRefusal(false)
	require.False(t, c.CounterSnapshot().Saturated)
	c.RecordForwardingMetadataRefusal(false)
	s := c.ToProto(0)
	require.True(t, s.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), s.GetForwardingMetadataRefusedPacketProducts())
	require.EqualValues(t, 300, s.BatchChannelDrops)
	require.Zero(t, s.GetForwardingPayloadRefusedPacketProducts())
}

func TestDiskWriteFailureAndQueueTotalsShareSnapshot(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).BestEffortDiskWriteFailedPacketProducts)
	c.EnableBestEffortDiskWriteCounter()
	initial := c.ToProto(0)
	require.NotNil(t, initial.BestEffortDiskWriteFailedPacketProducts)
	require.Zero(t, initial.GetBestEffortDiskWriteFailedPacketProducts())
	c.RecordBestEffortDiskWriteFailure(math.MaxUint64)
	full := c.ToProto(0)
	require.EqualValues(t, uint64(math.MaxUint64), full.GetBestEffortDiskWriteFailedPacketProducts())
	require.Equal(t, full.GetBestEffortDiskWriteFailedPacketProducts(), full.GetBatchQueueRefusedPacketProducts())
	require.Equal(t, full.BatchChannelDrops, full.GetBestEffortDiskWriteFailedPacketProducts())
	require.Equal(t, full.PacketsDropped, full.BatchChannelDrops)
	require.False(t, full.GetCountersSaturated())
	c.EnableBestEffortDiskWriteCounter()
	c.RecordBestEffortDiskWriteFailure(1)
	final := c.ToProto(0)
	require.Equal(t, full.CounterEpoch, final.CounterEpoch)
	require.Equal(t, full.PacketsDropped, final.GetBestEffortDiskWriteFailedPacketProducts())
	require.True(t, final.GetCountersSaturated())
}

func TestDiskCapacityRefusalsSaturateWithoutIncrementingWriteFailures(t *testing.T) {
	c := New()
	require.Nil(t, c.ToProto(0).BestEffortDiskCapacityRefusedPacketProducts)
	c.EnableBestEffortDiskWriteCounter()
	initial := c.ToProto(0)
	require.NotNil(t, initial.BestEffortDiskCapacityRefusedPacketProducts)
	require.Zero(t, initial.GetBestEffortDiskCapacityRefusedPacketProducts())
	c.RecordBestEffortDiskCapacityRefusal(math.MaxUint64)
	full := c.ToProto(0)
	require.False(t, full.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), full.GetBestEffortDiskCapacityRefusedPacketProducts())
	c.RecordBestEffortDiskCapacityRefusal(1)
	final := c.ToProto(0)
	require.Equal(t, initial.CounterEpoch, final.CounterEpoch)
	require.True(t, final.GetCountersSaturated())
	require.Equal(t, full.GetBestEffortDiskCapacityRefusedPacketProducts(), final.GetBestEffortDiskCapacityRefusedPacketProducts())
	require.Equal(t, final.GetBestEffortDiskCapacityRefusedPacketProducts(), final.GetBatchQueueRefusedPacketProducts())
	require.Equal(t, final.GetBatchQueueRefusedPacketProducts(), final.BatchChannelDrops)
	require.Equal(t, final.BatchChannelDrops, final.PacketsDropped)
	require.Zero(t, final.GetBestEffortDiskWriteFailedPacketProducts())
}
