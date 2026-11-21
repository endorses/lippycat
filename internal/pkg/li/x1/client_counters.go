//go:build li

package x1

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// addCounter requires the owning Client.mu. It affects diagnostics only;
// health timestamps and retry bookkeeping retain their independent semantics.
func (s *ClientStats) addCounter(value *uint64, delta uint64) {
	next, overflow := counterutil.Sum(*value, delta)
	*value = next
	s.CountersSaturated = s.CountersSaturated || overflow
}
