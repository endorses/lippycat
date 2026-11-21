//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// finiteEventPass belongs to one capture consumer. The dispatcher, producer,
// spool and transport remain run-owned; a new pass cannot reuse this completion
// marker or reset the event delivery sequence.
type finiteEventPass struct {
	mu      sync.Mutex
	once    sync.Once
	done    chan struct{}
	err     error
	target  eventspool.CompletionSnapshot
	settled bool // guarded by mu, like err and target
}

func (h *Hunter) prepareFiniteEventPass() error {
	if err := h.ctx.Err(); err != nil {
		return err
	}
	h.eventPassMu.Lock()
	defer h.eventPassMu.Unlock()
	if previous := h.eventPass; previous != nil {
		select {
		case <-previous.done:
		default:
			return errors.New("previous finite event consumer has not joined")
		}
		previous.mu.Lock()
		defer previous.mu.Unlock()
		if previous.err != nil {
			return fmt.Errorf("previous finite event production failed: %w", previous.err)
		}
		if !previous.settled {
			return errors.New("previous finite event custody has not settled")
		}
	}
	h.eventPass = &finiteEventPass{done: make(chan struct{})}
	return nil
}

func (h *Hunter) finiteEventPassDone() <-chan struct{} {
	h.eventPassMu.Lock()
	defer h.eventPassMu.Unlock()
	if h.eventPass == nil {
		return nil
	}
	return h.eventPass.done
}

// Capture the holder at consumer entry, so a delayed prior consumer cannot seal
// the next pass. No queue reads or protocol callbacks follow this finalizer.
func (h *Hunter) finiteEventConsumerFinisher() func() {
	h.eventPassMu.Lock()
	pass := h.eventPass
	h.eventPassMu.Unlock()
	return func() {
		if pass == nil {
			h.failTerminal(errors.New("finite event consumer has no pass owner"))
			return
		}
		h.finishFiniteEventProduction(pass)
	}
}

// The only packet consumer owns this pass boundary. EOF releases queued
// native TCP pages before an excluded final record can expire their analysis.
// Reset may originate residual events; flush joins their spool admission before
// freezing custody, while keeping the run-owned pipeline open for the next pass.
func (h *Hunter) finishFiniteEventProduction(pass *finiteEventPass) {
	pass.once.Do(func() {
		h.finishCaptureProtocols(h.ctx.Err() == nil)
		h.eventMu.Lock()
		if h.eventRuntime != nil {
			h.eventRuntime.EOFDomain(clockdomain.Replay)
		}
		h.eventMu.Unlock()
		h.finishEventObservation()
		var productionErr error
		h.eventMu.Lock()
		if h.eventRuntime != nil {
			if h.ctx.Err() != nil {
				h.eventRuntime.Close()
			} else if err := h.eventRuntime.Reset(); err != nil {
				productionErr = fmt.Errorf("reset finite event analysis: %w", err)
			}
		}
		dispatcher := h.eventDispatcher
		h.eventMu.Unlock()
		if dispatcher != nil {
			if h.ctx.Err() != nil {
				// Cancellation ends the run. Join accepted dispatcher/sink work
				// before final store teardown, even though admission is canceled.
				ctx, done := h.eventShutdownContext(h.ctx)
				productionErr = errors.Join(productionErr, closeJoinedEventDispatcher(ctx, dispatcher))
				done()
			} else {
				productionErr = errors.Join(productionErr, dispatcher.Flush(h.ctx))
			}
			h.sampleEventQueueLossesIfCurrent(dispatcher)
		}
		pass.mu.Lock()
		pass.err = productionErr
		if h.eventSpool != nil {
			pass.target = h.eventSpool.CompletionSnapshot()
		}
		pass.mu.Unlock()
		close(pass.done)
	})
}

func finiteEventCompletionError(snapshot eventspool.CompletionSnapshot) error {
	status := snapshot.Status
	switch {
	case status.DurabilityUncertain:
		return eventspool.ErrDurabilityUncertain
	case status.CheckpointRequired:
		return eventspool.ErrCheckpointRequired
	case status.Closed:
		return eventspool.ErrClosed
	case status.CleanupError != "":
		return fmt.Errorf("event spool cleanup incomplete: %s", status.CleanupError)
	}
	return nil
}

func (h *Hunter) completeFiniteEventOutput(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.eventPassMu.Lock()
	pass := h.eventPass
	h.eventPassMu.Unlock()
	if pass == nil || h.eventSpool == nil {
		return errors.New("finite event producer is not configured")
	}
	select {
	case <-pass.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := h.terminalError(); err != nil {
		return err
	}
	pass.mu.Lock()
	productionErr, target := pass.err, pass.target
	pass.mu.Unlock()
	if productionErr != nil {
		return fmt.Errorf("finish finite event production: %w", productionErr)
	}
	if err := finiteEventCompletionError(target); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := h.terminalError(); err != nil {
			return err
		}
		current := h.eventSpool.CompletionSnapshot()
		if err := finiteEventCompletionError(current); err != nil {
			return err
		}
		if current.SourceNodeID != target.SourceNodeID || current.ProducerSessionID != target.ProducerSessionID || current.LastBatchSequence != target.LastBatchSequence || current.LastEventSequence != target.LastEventSequence {
			return errors.New("finite event identity or production changed after final seal")
		}
		// This is the negotiated receiver contract. memory_only acknowledges volatile
		// receiver acceptance; reliable acknowledges durable receiver custody.
		if current.RetiredBatchSequence >= target.LastBatchSequence && current.Status.PendingRecords == 0 && current.Status.PendingLosses == 0 {
			h.eventPassMu.Lock()
			if h.eventPass != pass {
				h.eventPassMu.Unlock()
				return errors.New("finite event pass changed before custody settled")
			}
			pass.mu.Lock()
			pass.settled = true
			pass.mu.Unlock()
			h.eventPassMu.Unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Finite startup has already consumed and checked the one-shot readiness
// publication before opening input. Its consumer must not wait for a reconnect.
func (h *Hunter) initialEventAnalysisMode() (management.ForwardingMode, error) {
	if h.IsOfflineCapture() {
		return management.ForwardingMode_FORWARDING_MODE_EVENTS, nil
	}
	return h.connectionManager.WaitAcceptedMode(h.ctx)
}
