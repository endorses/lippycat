// Package counterutil provides overflow-safe cumulative accounting. Saturation
// markers describe lower bounds; they never turn a cumulative count into a gauge.
package counterutil

import (
	"math"
	"sync/atomic"
)

func Sum(values ...uint64) (uint64, bool) {
	var total uint64
	for _, value := range values {
		if math.MaxUint64-total < value {
			return math.MaxUint64, true
		}
		total += value
	}
	return total, false
}

// Add publishes the sticky marker before publishing a saturated value. Counts
// only increase, so a failed CAS cannot make an observed overflow disappear.
func Add(value *atomic.Uint64, delta uint64, saturated *atomic.Bool) {
	AddWithMarker(value, delta, func() { saturated.Store(true) })
}

// AddWithMarker allows a counter owned alongside an existing collector to use
// that collector's sticky marker. mark must be nonblocking and non-reentrant.
func AddWithMarker(value *atomic.Uint64, delta uint64, mark func()) {
	for {
		old := value.Load()
		next, overflow := Sum(old, delta)
		if overflow {
			mark()
		}
		if value.CompareAndSwap(old, next) {
			return
		}
	}
}
