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
