package eventanalysis

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// addOwnedCounter requires r.mu, like the analysis and assembler callbacks that
// own these counters. It never applies to gauges, parser state or authority IDs.
func (r *Runtime) addOwnedCounter(value *uint64, delta uint64) {
	next, overflow := counterutil.Sum(*value, delta)
	*value = next
	if overflow && !r.stats.OwnedCountersSaturated {
		r.stats.OwnedCountersSaturated = true
		if r.cfg.OnCountersSaturated != nil {
			r.cfg.OnCountersSaturated()
		}
	}
}
