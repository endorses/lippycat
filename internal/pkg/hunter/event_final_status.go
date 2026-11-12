//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// finalControlOwner publishes one complete run-owned control role atomically.
// Production always supplies the actual connection manager; implementations of
// FreezeForFinalStatus must remain atomic-only and must not call source owners.
type finalControlOwner struct{ control finalStatusControl }
type finalStatusControl interface {
	FreezeForFinalStatus()
	QuiesceSourceWorkers(context.Context) error
	PublishFinalHeartbeat(context.Context) error
}

// Stop policy and payload owners before joining capture or settling the event
// runtime. The existing configured send budget also bounds this control handoff;
// if it cannot finish, retire and join the transport before closing any stores.
func (h *Hunter) quiesceControlSources(parent context.Context, cancel context.CancelFunc, wg *sync.WaitGroup) {
	control := h.finalControl.Load()
	if control == nil {
		return
	}
	// Cleanup may discover the first terminal sink fault. Pin the existing lane
	// before settling owners, while ordinary shutdown still sends no extra report.
	control.control.FreezeForFinalStatus()
	handoff, done := context.WithTimeout(parent, h.config.SendTimeout)
	defer done()
	if err := control.control.QuiesceSourceWorkers(handoff); err != nil {
		logger.Warn("Source control handoff requires transport retirement", "error", err)
		cancel()
		wg.Wait()
	}
}

// Called after capture and source workers join. Closing the runtime and
// dispatcher can add final loss metadata; retain spool ownership until the last
// pinned diagnostic attempt and every transport payload owner have joined.
func (h *Hunter) closeEventsWithFinalStatus(parent context.Context, cancel context.CancelFunc, wg *sync.WaitGroup) {
	// A pass factory may have started native workers before source activation
	// failed, so no event consumer exists to run its usual EOF finalizer. Join
	// that owner while dispatcher admission and spool custody are still alive.
	// Native close callbacks may acquire eventMu or publish final events.
	if err := h.CloseCaptureProtocolPass(); err != nil {
		h.failTerminal(fmt.Errorf("close native event capture pass: %w", err))
		logger.Error("Failed to close native event capture pass", "error", err)
	}
	h.eventMu.Lock()
	if h.eventRuntime != nil {
		h.eventRuntime.Close()
	}
	if h.eventDispatcher != nil {
		if err := h.eventDispatcher.Close(context.Background()); err != nil {
			h.failTerminal(fmt.Errorf("close hunter event dispatcher: %w", err))
			logger.Error("Failed to close hunter event dispatcher", "error", err)
		}
	}
	h.eventMu.Unlock()
	if control := h.finalControl.Load(); control != nil && h.hasTerminalFault() && parent.Err() == nil {
		publication, done := context.WithTimeout(parent, h.config.SendTimeout)
		if err := control.control.PublishFinalHeartbeat(publication); err != nil {
			// Diagnostics cannot replace the first producer/storage/authority cause.
			logger.Warn("Final event loss status was not acknowledged", "error", err)
		}
		done()
	}
	cancel()
	wg.Wait()
	h.eventMu.Lock()
	defer h.eventMu.Unlock()
	if h.eventSpool != nil {
		if err := h.eventSpool.Close(); err != nil {
			h.failTerminal(fmt.Errorf("close hunter event spool: %w", err))
			logger.Error("Failed to close hunter event spool", "error", err)
		}
	}
}
