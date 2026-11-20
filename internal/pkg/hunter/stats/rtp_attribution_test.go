//go:build hunter || all

package stats

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRTPAttributionAdditiveSourceLifetimeAndSaturation(t *testing.T) {
	c := New()
	epoch := c.ToProto(0).CounterEpoch
	c.RecordRTPAttribution(math.MaxUint64, math.MaxUint64, math.MaxUint64)
	exact := c.ToProto(0)
	require.False(t, exact.GetCountersSaturated())
	c.RecordRTPAttribution(0, 0, 0)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordRTPAttribution(1, 1, 1)
	c.RecordRTPAttribution(0, 0, 0)
	s := c.ToProto(0)
	require.True(t, s.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), s.RtpOwnershipUnresolved)
	require.Equal(t, uint64(math.MaxUint64), s.RtpOwnershipAmbiguous)
	require.Equal(t, uint64(math.MaxUint64), s.IdentityInheritanceSuppressed)
	require.Equal(t, epoch, s.CounterEpoch)
	require.Zero(t, s.PacketsDropped, "attribution failure does not manufacture packet loss")
	s.RtpOwnershipUnresolved = 0
	require.Equal(t, uint64(math.MaxUint64), c.ToProto(0).RtpOwnershipUnresolved)
	other := New()
	require.NotEqual(t, epoch, other.ToProto(0).CounterEpoch)
	require.Zero(t, other.ToProto(0).RtpOwnershipUnresolved)
}

func TestRTPAttributionCallbackSnapshotBarrier(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				c.RecordRTPAttribution(1, 2, 3)
			}
		})
	}
	for range 1000 {
		s := c.ToProto(0)
		require.Equal(t, s.RtpOwnershipUnresolved*2, s.RtpOwnershipAmbiguous)
		require.Equal(t, s.RtpOwnershipUnresolved*3, s.IdentityInheritanceSuppressed)
	}
	wg.Wait()
	require.EqualValues(t, 8000, c.ToProto(0).RtpOwnershipUnresolved)
	// A legacy replacement snapshot remains coherent under the same barrier.
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				c.SetRTPAttribution(5, 10, 15)
			}
		})
	}
	for range 1000 {
		s := c.ToProto(0)
		require.Equal(t, s.RtpOwnershipUnresolved*2, s.RtpOwnershipAmbiguous)
		require.Equal(t, s.RtpOwnershipUnresolved*3, s.IdentityInheritanceSuppressed)
	}
	wg.Wait()
}
