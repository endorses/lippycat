//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSendErrorCounterSubsetSnapshotAndSaturation(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.NotNil(t, initial.SendErrorPacketProducts)
	require.Zero(t, initial.GetSendErrorPacketProducts())
	c.IncrementDropped(7)
	c.IncrementRetirementDiscards(2)
	c.RecordSendErrorPacketProducts(3)
	s := c.ToProto(0)
	require.EqualValues(t, 3, s.GetSendErrorPacketProducts())
	require.EqualValues(t, 10, s.BatchChannelDrops)
	require.EqualValues(t, 12, s.PacketsDropped, "the send-error subset is not another additive loss")
	require.Zero(t, initial.GetSendErrorPacketProducts())
	*s.SendErrorPacketProducts = 999
	require.EqualValues(t, 3, c.GetSendErrorPacketProducts())
	require.Equal(t, initial.CounterEpoch, c.CounterSnapshot().Epoch)

	c = New()
	c.RecordSendErrorPacketProducts(math.MaxUint64)
	exact := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.GetSendErrorPacketProducts())
	require.False(t, exact.GetCountersSaturated())
	c.RecordSendErrorPacketProducts(0)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordSendErrorPacketProducts(1)
	overflow := c.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), overflow.GetSendErrorPacketProducts())
	require.Equal(t, uint64(math.MaxUint64), overflow.BatchChannelDrops)
	require.True(t, overflow.GetCountersSaturated())
	c.RecordSendErrorPacketProducts(0)
	require.True(t, c.ToProto(0).GetCountersSaturated())
	require.Equal(t, exact.CounterEpoch, overflow.CounterEpoch)
	require.NotEqual(t, overflow.CounterEpoch, New().ToProto(0).CounterEpoch)
}

func TestSendErrorCounterCoherentConcurrentSnapshots(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				c.RecordSendErrorPacketProducts(1)
			}
		})
	}
	for range 100 {
		s := c.CounterSnapshot()
		require.Equal(t, s.SendErrorPacketProducts, s.PostCaptureDropped)
		heartbeat := c.ToProto(0)
		require.Equal(t, heartbeat.GetSendErrorPacketProducts(), heartbeat.BatchChannelDrops)
	}
	wg.Wait()
	require.EqualValues(t, 4000, c.GetSendErrorPacketProducts())
	c.sendErrorPacketProducts.Store(math.MaxUint64 - 2)
	c.packetsDropped.Store(math.MaxUint64 - 2)
	for range 8 {
		wg.Go(func() { c.RecordSendErrorPacketProducts(1) })
	}
	wg.Wait()
	s := c.CounterSnapshot()
	require.Equal(t, uint64(math.MaxUint64), s.SendErrorPacketProducts)
	require.Equal(t, s.SendErrorPacketProducts, s.PostCaptureDropped)
	require.True(t, s.Saturated)
}
