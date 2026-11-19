package events

import (
	"context"
	"time"
)

// EnqueueLossless waits for bounded queue space and routes an accepted event to
// every subscribed sink without pressure drops. It is intended for offline
// analysis with a dedicated dispatcher; sharing it with live producers can slow
// their delivery. Flush or Stop is still required to wait for sink completion.
// Cancellation or Stop interrupts admission, but does not discard accepted work.
func (d *Dispatcher) EnqueueLossless(ctx context.Context, ev Event) bool {
	var terminalErr error
	allocatedHere := false
	defer func() { d.notifyTerminal(terminalErr) }()
	if isNilEvent(ev) {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.started || d.stopped {
		d.recordRefusal(ev, allocatedHere)
		return false
	}
	// Only lossless admissions hold admissionMu while waiting for capacity.
	// Serialize those callers with a cancellable gate so another blocked
	// producer cannot prevent this caller from observing cancellation.
	select {
	case d.losslessAdmission <- struct{}{}:
		defer func() { <-d.losslessAdmission }()
	case <-ctx.Done():
		d.recordRefusal(ev, allocatedHere)
		return false
	case <-d.ctx.Done():
		d.recordRefusal(ev, allocatedHere)
		return false
	case <-d.stopping:
		d.recordRefusal(ev, allocatedHere)
		return false
	}
	d.admissionMu.Lock()
	defer d.admissionMu.Unlock()
	select {
	case <-ctx.Done():
		d.recordRefusal(ev, allocatedHere)
		return false
	case <-d.ctx.Done():
		d.recordRefusal(ev, allocatedHere)
		return false
	case <-d.stopping:
		d.recordRefusal(ev, allocatedHere)
		return false
	default:
	}
	if d.cfg.Producer != nil {
		input := ev
		ev = d.cfg.Producer.Assign(ev)
		if isNilEvent(ev) || !hasDeliveryIdentity(ev.Envelope()) {
			terminalErr = d.assignmentFailure(input)
			d.recordRefusal(input, false)
			return false
		}
		allocatedHere = !hasDeliveryIdentity(input.Envelope())
	}
	if d.terminal.Load() {
		d.recordRefusal(ev, allocatedHere)
		return false
	}
	select {
	case d.queue <- dispatchItem{event: ev, admittedAt: time.Now(), lossless: true}:
		d.addCounter(&d.enqueued, 1)
		return true
	case <-ctx.Done():
	case <-d.ctx.Done():
	case <-d.stopping:
	}
	d.recordRefusal(ev, allocatedHere)
	return false
}
