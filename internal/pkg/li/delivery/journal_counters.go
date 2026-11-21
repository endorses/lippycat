//go:build li

package delivery

import (
	"crypto/rand"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// activateCounters runs after successful runtime activation, before launching
// workers. Prepared and read-only owners do not qualify diagnostic zeroes.
func (j *Journal) activateCounters() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.readOnly && !j.cfg.offline && j.stats.CounterEpoch == "" {
		j.stats.CounterEpoch = rand.Text()
	}
}

// addCounterLocked requires j.mu. It cannot alter exact occupancy, durable
// authority or refusal decisions. Uncertain remains bounded by the first-fault
// fence and the existing pending limit, and does not use this helper.
func (j *Journal) addCounterLocked(value *uint64, count uint64) {
	next, overflow := counterutil.Sum(*value, count)
	*value = next
	j.stats.CountersSaturated = j.stats.CountersSaturated || overflow
}
