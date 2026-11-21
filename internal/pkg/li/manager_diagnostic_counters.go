//go:build li

package li

import (
	"crypto/rand"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// Each group belongs to one constructed Manager, independently of task state.
// Its lock protects diagnostics only and is never held across external work.
type managerDiagnosticOwner struct {
	mu        sync.Mutex
	epoch     string
	saturated bool
}

func newManagerDiagnosticOwner() managerDiagnosticOwner {
	return managerDiagnosticOwner{epoch: rand.Text()}
}
func (o *managerDiagnosticOwner) increment(value, delta uint64) (uint64, string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, overflow := counterutil.Sum(value, delta)
	o.saturated = o.saturated || overflow
	return next, o.epoch, o.saturated
}
func (o *managerDiagnosticOwner) metadata() (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.epoch, o.saturated
}
func (o *managerDiagnosticOwner) addAtomic(value *atomic.Uint64, delta uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, overflow := counterutil.Sum(value.Load(), delta)
	value.Store(next)
	o.saturated = o.saturated || overflow
}
func (o *managerDiagnosticOwner) snapshotAtomic(value *atomic.Uint64) (uint64, string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return value.Load(), o.epoch, o.saturated
}
func (o *managerDiagnosticOwner) advanceSnapshot(attempts, warnings uint64, suppressed bool) (uint64, uint64, string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	attempts, overflow := counterutil.Sum(attempts, 1)
	o.saturated = o.saturated || overflow
	if suppressed {
		var overflow bool
		warnings, overflow = counterutil.Sum(warnings, 1)
		o.saturated = o.saturated || overflow
	}
	return attempts, warnings, o.epoch, o.saturated
}
func nextDiagnosticOrdinal(value uint64) uint64 { next, _ := counterutil.Sum(value, 1); return next }
