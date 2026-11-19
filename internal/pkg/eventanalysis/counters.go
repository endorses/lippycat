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

// recordRetentionRefusalLocked is the immutable ledger callback. Runtime.mu is
// already held; nested ledger, assembler or SMTP locks may also be held. Only
// scalar state is updated here, with no locking, reentry or external callbacks.
func (r *Runtime) recordRetentionRefusalLocked(saturated bool) {
	r.stats.RetentionCountersSaturated = r.stats.RetentionCountersSaturated || saturated
	if outcome := r.activeObservationOutcome; outcome != nil {
		next, overflow := counterutil.Sum(outcome.RetentionRefusals, 1)
		outcome.RetentionRefusals = next
		outcome.RetentionRefusalsSaturated = outcome.RetentionRefusalsSaturated || overflow
	}
}

// notifyRetentionCountersSaturatedLocked runs only at a mutating public entry
// point's exit, after nested owner locks have unwound. Snapshots never call it.
func (r *Runtime) notifyRetentionCountersSaturatedLocked() {
	if r.stats.RetentionCountersSaturated && !r.retentionSaturationNotified {
		r.retentionSaturationNotified = true
		if r.cfg.OnRetentionCountersSaturated != nil {
			r.cfg.OnRetentionCountersSaturated()
		}
	}
}

// recordAssociationCountersSaturatedLocked is the private DHCP/NTP observer.
// Runtime.mu is already held by every runtime-owned tracker mutation. Nested
// tracker locks may still be held, so this records scalar state only.
func (r *Runtime) recordAssociationCountersSaturatedLocked() {
	r.stats.AssociationCountersSaturated = true
}

// notifyCounterObserversLocked runs at mutating public entry exits, after all
// nested owner locks unwind. Reading diagnostics never invokes an observer.
func (r *Runtime) notifyCounterObserversLocked() {
	r.notifyRetentionCountersSaturatedLocked()
	if r.stats.AssociationCountersSaturated && !r.associationSaturationNotified {
		r.associationSaturationNotified = true
		if r.cfg.OnAssociationCountersSaturated != nil {
			r.cfg.OnAssociationCountersSaturated()
		}
	}
}
