//go:build processor || tap || all

package processor

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// Caller holds radiusLIMu. Callback outcomes are diagnostic only; neither the
// process-global encoding owner nor allocator/task authority shares this marker.
func (stats *radiusDeliveryStats) addCounter(value *uint64, count uint64) {
	next, overflow := counterutil.Sum(*value, count)
	stats.CountersSaturated = stats.CountersSaturated || overflow
	*value = next
}
