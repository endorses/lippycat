//go:build hunter || all

package capture

import (
	"context"
	"fmt"
	"math"
	"sync/atomic"
)

// ErrCaptureAdmissionStopped is a permanent source-admission fence for this
// manager. It is cancellation, not a new source or authorization failure.
var ErrCaptureAdmissionStopped = fmt.Errorf("capture admission is stopped: %w", context.Canceled)

// Epoch publication and the stop fence share one CAS. Stop retains the exact
// last accepted identity; a delayed source cannot publish a new one afterward.
// Permits describe already-admitted irreversible policy callbacks, not workers.
type captureAdmissionState struct {
	stopped bool
	epoch   *string
	permits uint64
}

type captureAdmissionGate struct {
	state atomic.Pointer[captureAdmissionState]
}

func admissionValue(state *captureAdmissionState) captureAdmissionState {
	if state == nil {
		return captureAdmissionState{}
	}
	return *state
}

// StopAdmission irreversibly refuses new source admission and cancels the
// currently published capture setup. It neither joins an owner nor closes its
// output, changes its capture identity, or cancels native/consumer/delivery work.
// Unlike RequestStop and Quiesce, it cannot be undone by another Start.
//
// Policy callbacks with a permit acquired before this atomic fence may finish.
// They cannot reopen input afterward. The run owner must join them separately.
// This method never acquires lifecycle/result locks, including when called from
// an admitted publication callback or an access owner holding its own locks.
func (m *Manager) StopAdmission() {
	if m == nil {
		return
	}
	for {
		old := m.admission.state.Load()
		next := admissionValue(old)
		if next.stopped {
			break
		}
		next.stopped = true
		if m.admission.state.CompareAndSwap(old, &next) {
			break
		}
	}
	m.RequestStop()
	if buffer := m.stopBuffer.Load(); buffer != nil {
		buffer.FenceInputs()
	}
}

func (m *Manager) checkAdmission() error {
	if admissionValue(m.admission.state.Load()).stopped {
		return ErrCaptureAdmissionStopped
	}
	return nil
}

func (m *Manager) publishCaptureEpoch(epoch *string) error {
	for {
		old := m.admission.state.Load()
		next := admissionValue(old)
		if next.stopped {
			return ErrCaptureAdmissionStopped
		}
		next.epoch = epoch
		if m.admission.state.CompareAndSwap(old, &next) {
			return nil
		}
	}
}

// Admission permits make irreversible publication's linearization explicit.
// Stop never waits for a permit: callbacks may themselves initiate shutdown.
func (m *Manager) withAdmissionCommit(commit func() error) error {
	for {
		old := m.admission.state.Load()
		next := admissionValue(old)
		if next.stopped || next.permits == math.MaxUint64 {
			return ErrCaptureAdmissionStopped
		}
		next.permits++
		if m.admission.state.CompareAndSwap(old, &next) {
			break
		}
	}
	defer func() {
		for {
			old := m.admission.state.Load()
			next := admissionValue(old)
			next.permits--
			if m.admission.state.CompareAndSwap(old, &next) {
				return
			}
		}
	}()
	return commit()
}
