//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// drainAcceptedEvents is called after capture inputs have closed. It joins the
// packet consumer before native EOF, then waits for receiver custody of the
// sealed spool target. A caller deadline never closes the retained spool.
func (h *Hunter) drainAcceptedEvents(ctx context.Context) error {
	if h.IsOfflineCapture() {
		return h.completeFiniteEventOutput(ctx)
	}
	if done := h.eventAnalysisDone; done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.ownedHTTPProcessor != nil {
		h.ownedHTTPProcessor.FinishCapture()
	}
	if finisher, ok := h.packetProcessor.(interface{ FinishCapture(context.Context) error }); ok {
		if err := finisher.FinishCapture(ctx); err != nil {
			return fmt.Errorf("finish native event capture: %w", err)
		}
	}
	h.eventMu.Lock()
	runtime, dispatcher, spool := h.eventRuntime, h.eventDispatcher, h.eventSpool
	h.eventMu.Unlock()
	if runtime != nil {
		runtime.Close()
	}
	if dispatcher != nil {
		if err := dispatcher.Stop(ctx); err != nil {
			return fmt.Errorf("seal accepted events: %w", err)
		}
		h.sampleEventQueueLossesIfCurrent(dispatcher)
	}
	if spool == nil {
		return errors.New("event drain has no spool owner")
	}
	return h.waitEventCustody(ctx, spool.CompletionSnapshot())
}

func (h *Hunter) waitEventCustody(ctx context.Context, target eventspool.CompletionSnapshot) error {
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
			return errors.New("event identity or production changed after shutdown seal")
		}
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
