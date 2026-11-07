package counterutil

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSumAndConcurrentSaturationNeverWrap(t *testing.T) {
	for _, tc := range []struct {
		values    []uint64
		want      uint64
		saturated bool
	}{
		{nil, 0, false}, {[]uint64{math.MaxUint64, 0}, math.MaxUint64, false},
		{[]uint64{math.MaxUint64 - 1, 1}, math.MaxUint64, false},
		{[]uint64{math.MaxUint64 - 1, 2}, math.MaxUint64, true},
	} {
		value, saturated := Sum(tc.values...)
		require.Equal(t, tc.want, value)
		require.Equal(t, tc.saturated, saturated)
	}
	var value atomic.Uint64
	var saturated atomic.Bool
	value.Store(math.MaxUint64 - 100)
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				Add(&value, 1, &saturated)
			}
		})
	}
	workers.Wait()
	require.Equal(t, uint64(math.MaxUint64), value.Load())
	require.True(t, saturated.Load())
	Add(&value, 0, &saturated)
	require.True(t, saturated.Load())
}
