//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// The only packet consumer owns this terminal boundary. EOF releases queued
// native TCP pages before an excluded final record can expire their analysis.
// Runtime close may originate final events; dispatcher close must join their
// durable admission while source and connection contexts are still alive.
func (h *Hunter) finishFiniteEventProduction() {
	h.eventProductionOnce.Do(func() {
		h.finishCaptureProtocols(h.ctx.Err() == nil)
		h.eventMu.Lock()
		if h.eventRuntime != nil {
			h.eventRuntime.EOFDomain(clockdomain.Replay)
		}
		h.eventMu.Unlock()
		h.finishEventObservation()
		h.eventMu.Lock()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			h.eventProductionErr = h.eventDispatcher.Close(context.Background())
			h.sampleEventQueueLosses(h.eventDispatcher)
		}
		h.eventMu.Unlock()
		if h.eventProductionDone != nil {
			close(h.eventProductionDone)
		}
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
	if h.eventProductionDone == nil || h.eventSpool == nil {
		return errors.New("finite event producer is not configured")
	}
	select {
	case <-h.eventProductionDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := h.terminalError(); err != nil {
		return err
	}
	h.eventMu.RLock()
	productionErr := h.eventProductionErr
	h.eventMu.RUnlock()
	if productionErr != nil {
		return fmt.Errorf("finish finite event production: %w", productionErr)
	}
	target := h.eventSpool.CompletionSnapshot()
	if err := finiteEventCompletionError(target); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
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
