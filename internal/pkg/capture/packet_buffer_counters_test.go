package capture

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketBufferCounterOverflowIsStickyAndNeverNegative(t *testing.T) {
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	atomic.StoreInt64(&pb.dropped, math.MaxInt64-1)
	pb.incrementCounter(&pb.dropped)
	require.False(t, pb.Snapshot().CountersSaturated, "exact maximum is still representable")
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				pb.incrementCounter(&pb.dropped)
			}
		})
	}
	workers.Wait()
	snapshot := pb.Snapshot()
	require.Equal(t, int64(math.MaxInt64), snapshot.RegularDropped)
	require.True(t, snapshot.CountersSaturated)
	pb.incrementCounter(&pb.sipDemoted)
	require.True(t, pb.Snapshot().CountersSaturated)
	require.Equal(t, int64(1), pb.GetSIPDemoted())
}
