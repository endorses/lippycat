//go:build hunter || all

package hunter

import (
	"context"
	"errors"

	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
)

var errEventLossSequenceExhausted = errors.New("exhausted event producer cannot assign remaining exact loss coverage another batch sequence")

// failTerminal preserves the first run-owned failure before waking cancellation
// observers. It never joins workers or enters capture, policy or spool locks,
// so callbacks can fence source admission without reentering those owners.
func (h *Hunter) failTerminal(err error) {
	if err == nil {
		return
	}
	h.healthMu.Lock()
	if h.terminalFault == nil {
		h.terminalFault = err
		// Freeze is atomic-only: fault callbacks can hold source admission locks.
		// Keep it inside the first-cause barrier so a second caller cannot cancel
		// the producer before the first caller pins its diagnostic generation.
		// Never observe spool metadata or send from this callback.
		if control := h.finalControl.Load(); control != nil {
			control.control.FreezeForFinalStatus()
		}
	}
	h.healthMu.Unlock()
	if state := h.shutdown.Load(); state != nil {
		state.coordinator.Abort()
	}
	if h.captureManager != nil {
		h.captureManager.StopAdmission()
	}
	if h.cancel != nil {
		h.cancel()
	}
}

func (h *Hunter) terminalError() error {
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return h.terminalFault
}

// Health polling reads only the latched cause. In particular it must not renew
// a capture lease, sample a spool destructively or change delivery ownership.
func (h *Hunter) hasTerminalFault() bool { return h.terminalError() != nil }

// Policy boundaries can be interrupted by the caller's normal shutdown. A
// joined storage failure still counts as a fault even if cancellation is also
// present; only a tree containing exclusively cancellation causes is benign.
func (h *Hunter) failPolicyBoundary(err error) {
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() && onlyCancellation(err) {
		return
	}
	// The permanent gate may become visible before the run cancellation. It
	// is deliberate retirement, while a joined storage/owner error stays fatal.
	if errors.Is(err, huntercapture.ErrCaptureAdmissionStopped) && onlyCancellation(err) {
		return
	}
	if h.ctx != nil && h.ctx.Err() != nil && onlyCancellation(err) {
		return
	}
	h.failTerminal(err)
}

// Capture synchronous setup failure before deferred cleanup can report a later
// error. Preserve the original returned error and ordinary cancellation result.
func (h *Hunter) startError(err error) error {
	if h.captureManager != nil {
		h.captureManager.StopAdmission()
	}
	h.failPolicyBoundary(err)
	h.beginShutdownCleanup()
	return err
}

func onlyCancellation(err error) bool {
	if err == nil {
		return false
	}
	if terminal, ok := err.(interface{ TerminalSinkError() bool }); ok && terminal.TerminalSinkError() {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !onlyCancellation(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return onlyCancellation(wrapped.Unwrap())
	default:
		return err == context.Canceled || err == context.DeadlineExceeded
	}
}
