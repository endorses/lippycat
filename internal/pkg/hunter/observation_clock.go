//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"time"
)

func (h *Hunter) advanceCaptureObservation(at time.Time) {
	if h.applicationFilter != nil {
		h.applicationFilter.AdvanceObservation(at)
	}
	if h.dnsProcessor != nil {
		h.dnsProcessor.AdvanceObservation(at)
	}
}
func (h *Hunter) finishEventObservation() {
	if h.captureManager == nil {
		return
	}
	at, known := h.captureManager.FinalObservationTime()
	if !known {
		return
	}
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	h.advanceCaptureObservation(at)
	if h.eventRuntime != nil {
		h.eventRuntime.Expire(at)
	}
}
func (h *Hunter) advanceEventObservation(info capture.PacketInfo) {
	h.advanceCaptureObservation(info.ObservationTime)
	if info.ObservationTimeKnown && h.eventRuntime != nil {
		h.eventRuntime.Expire(info.ObservationTime)
	}
}
