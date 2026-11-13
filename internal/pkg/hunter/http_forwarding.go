//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
)

// forwardSelectedHTTPPacket carries original-local and completed-owner evidence
// through producer acceptance and sealing. The producer owns release on return.
func (h *Hunter) forwardSelectedHTTPPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection httpPacketSelection, guard func() bool, release func()) error {
	return h.httpPacketSelectionProvider().forwardSelectedHTTPPacket(info, metadata, selection, guard, release)
}

// RecordHTTPLoss reports reconstruction loss separately from transport failures.
func (h *Hunter) RecordHTTPLoss(reason string, packets uint64) {
	if h.statsCollector == nil {
		return
	}
	h.statsCollector.IncrementAnalysisLoss(1)
	h.statsCollector.IncrementQueueLoss(packets)
}

// finishCaptureProtocols preserves the capture owner through reconnect, then
// joins native EOF before the producer's final seal at capture shutdown.
func (h *Hunter) finishCaptureProtocols(sourceEnded bool) {
	if sourceEnded && h.captureManager != nil && h.captureManager.IsOffline() {
		if at, known := h.captureManager.FinalObservationTime(); known {
			var err error
			if recorder, ok := h.packetProcessor.(interface{ RecordFinalReplayObservation(time.Time) error }); ok {
				// Async SIP owners apply the final clock only after native EOF
				// makes queued gap pages reachable and their callbacks drain.
				err = recorder.RecordFinalReplayObservation(at)
			} else if observer, ok := h.packetProcessor.(interface{ AdvanceReplayObservation(time.Time) error }); ok {
				err = observer.AdvanceReplayObservation(at)
			}
			if err != nil {
				h.failPolicyBoundary(fmt.Errorf("advance final protocol observation: %w", err))
			}
		}
	}
	if h.ownedHTTPProcessor != nil && (sourceEnded || h.ctx != nil && h.ctx.Err() != nil) {
		h.ownedHTTPProcessor.FinishCapture()
	}
	if sourceEnded || h.ctx != nil && h.ctx.Err() != nil {
		if finisher, ok := h.packetProcessor.(interface{ FinishCapture(context.Context) error }); ok {
			if err := finisher.FinishCapture(h.ctx); err != nil {
				h.failPolicyBoundary(fmt.Errorf("finish capture protocols: %w", err))
			}
		}
	}
}
