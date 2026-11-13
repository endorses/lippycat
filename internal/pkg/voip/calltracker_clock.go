package voip

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/google/gopacket/layers"
)

// ObservationClock is the immutable analysis clock selected at construction.
// Authorization and output transport deadlines do not use this clock.
func (ct *CallTracker) ObservationClock() *observationclock.Clock { return ct.clock }

// AdvanceObservation must run after accepted parser/sink work has drained.
func (ct *CallTracker) AdvanceObservation(at time.Time) {
	ct.clock.Advance(at)
	ct.ExpireObservationCurrent()
}

func (ct *CallTracker) GetOrCreateCallAt(id string, link layers.LinkType, physicalAt time.Time) *CallInfo {
	call, err := ct.GetOrCreateCallCheckedAt(id, link, physicalAt)
	if err != nil {
		ct.reportSIPRetentionError(err)
	}
	return call
}

// callExpiredLocked keeps retention independent of physical presentation times.
// Completion deadlines are exact-generation deadlines, including pinned calls,
// matching the live trailing-media completion timer contract.
func (ct *CallTracker) callExpiredLocked(call *CallInfo, now time.Time) bool {
	if call == nil {
		return false
	}
	if call.completionKnown && !now.Before(call.completionDeadline) {
		return true
	}
	if ct.config.CallExpirationTime <= 0 || ct.registry.IsPinned(call.identityKey()) {
		return false
	}
	last := call.retainedLast
	if !call.retentionKnown {
		last = call.LastUpdated
	}
	return !now.Before(last.Add(ct.config.CallExpirationTime))
}

// ExpireObservationCurrent retires expired state without refreshing it. A
// lifecycle observer may reenter lookup while its lifecycle gate is held; those
// lookups reject expired objects under mu and leave notifications to the next
// owner boundary instead of recursively acquiring lifecycleMu.
func (ct *CallTracker) ExpireObservationCurrent() {
	now := ct.clock.Now()
	if !ct.lifecycleMu.TryLock() {
		return
	}
	defer ct.lifecycleMu.Unlock()
	// Detach one at a time: no unaccounted temporary vector of retained calls.
	for {
		ct.mu.Lock()
		var expired *CallInfo
		for id, call := range ct.callMap {
			if ct.callExpiredLocked(call, now) {
				expired = ct.detachCallLocked(id)
				break
			}
		}
		ct.mu.Unlock()
		if expired == nil {
			return
		}
		if err := ct.notifyCallEnded(expired); err != nil {
			logger.Error("Failed to close expired call output", "call_id", SanitizeCallIDForLogging(expired.CallID), "error", err)
		}
	}
}
