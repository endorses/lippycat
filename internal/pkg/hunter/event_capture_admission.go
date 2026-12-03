//go:build hunter || all

package hunter

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
)

// analyzeEventPacket acquires the analysis/publication boundary AFTER dequeue.
// A dequeued packet is invisible to queue draining; its physical capture epoch
// must still belong to the active capture before it can mutate replacement state.
func (h *Hunter) analyzeEventPacket(info capture.PacketInfo) {
	if h.usingVoIPEventSink() {
		h.processVoIPEventInput(info)
		return
	}
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	if !h.eventCaptureAdmitted(info) {
		return
	}
	if h.config.RADIUSOnly {
		if !h.selectRADIUSEvent(&info) {
			return
		}
		h.statsCollector.IncrementMatched()
	} else if h.httpEventSelector != nil || h.dnsEventSelector != nil || h.tlsEventSelector != nil || h.smtpEventSelector != nil {
		// Dedicated application selection runs on completed messages. All capture-eligible
		// fragments must reach reconstruction before field predicates run.
	} else if h.packetProcessor != nil {
		if !h.packetProcessor.ProcessPacket(info) {
			return
		}
		h.statsCollector.IncrementMatched()
	} else if h.applicationFilter != nil {
		if matched, _ := h.applicationFilter.MatchPacketWithIDs(info.Packet); !matched {
			return
		}
		h.statsCollector.IncrementMatched()
	}
	h.observeEventOriginal(info)
}

// selectRADIUSEvent runs after physical capture and destination admission,
// under the same event publication boundary as the analyzer. The shared
// capture owner survives transport reconnects, and only a source change
// retires its live transactions.
func (h *Hunter) selectRADIUSEvent(info *capture.PacketInfo) bool {
	if capture.ExpiryClockDomain(*info) == clockdomain.Live {
		if err := h.radiusProcessor.AdvanceCaptureBoundary(h.captureManager.CaptureReopenBoundary()); err != nil {
			h.statsCollector.IncrementAnalysisLoss(1)
			logger.Error("Reset RADIUS event capture epoch", "error", err)
			return false
		}
	}
	var matcher radius.ObservationMatcher
	if h.applicationFilter != nil {
		matcher = h.applicationFilter
	}
	matcher = radius.CombineMatchers(matcher, h.config.RADIUSMatcher)
	info.RADIUS = capture.ObserveRADIUS(h.radiusProcessor, *info, matcher)
	if info.RADIUS == nil {
		return false
	}
	if matcher != nil && radiusconfig.Selected(matcher, info.RADIUS) {
		return true
	}
	if h.config.RADIUSMatcher != nil {
		return false
	}
	if h.applicationFilter == nil {
		return true
	}
	matched, _ := h.applicationFilter.MatchPacketWithIDs(info.Packet)
	return matched
}

// Caller holds eventMu for the currently installed producer session.
func (h *Hunter) eventCaptureAdmitted(info capture.PacketInfo) bool {
	scope := info.ObservationScope
	stamped := capture.PacketObservationScope(info.Packet)
	if !scope.Available() {
		scope = stamped
	}
	if h.captureManager == nil || scope.NodeID() != h.config.HunterID ||
		!h.captureManager.OwnsCaptureEpoch(scope.CaptureEpoch()) ||
		stamped.Available() && stamped.CaptureEpoch() != scope.CaptureEpoch() {
		h.statsCollector.RecordDroppedCaptureQueueRetirement(1)
		return false
	}
	h.advanceEventObservation(info)
	// A physical epoch is correlation identity, not an authorization lease.
	if h.filterManager == nil || !h.filterManager.CaptureAllowed(time.Now()) {
		h.statsCollector.RecordDroppedCaptureQueueRetirement(1)
		return false
	}
	if !h.eventDestinationProductionAllowed() {
		h.statsCollector.IncrementCaptureQueueRetiredPacketProducts(1)
		return false
	}
	if h.eventRuntime == nil {
		h.statsCollector.IncrementAnalysisLoss(1)
		return false
	}
	return true
}

// observeEventOriginal consumes an already selected observation under eventMu.
func (h *Hunter) observeEventOriginal(info capture.PacketInfo) {
	outcome, err := h.eventRuntime.ObservePacketWithOutcome(h.eventOriginalSource(info), info)
	h.recordEventObservation(outcome, err)
}

func (h *Hunter) eventOriginalSource(info capture.PacketInfo) eventanalysis.Source {
	return eventanalysis.Source{NodeID: h.config.HunterID, CaptureSource: h.config.HunterID, InterfaceName: info.Interface, CaptureScope: events.CaptureScopeFiltered}
}

func (h *Hunter) recordEventObservation(outcome eventanalysis.ObservationOutcome, err error) {
	// Count refusals of actual analysis reservations wherever the runtime
	// observes them, including generic reassembly. No event identity was lost
	// at this boundary, and one observation can encounter multiple refusals.
	h.statsCollector.IncrementAnalysisLoss(outcome.RetentionRefusals)
	if outcome.RetentionRefusalsSaturated {
		h.statsCollector.MarkCountersSaturated()
	}
	if err != nil {
		if outcome.RetentionRefusals == 0 {
			h.statsCollector.IncrementAnalysisLoss(1)
		}
		logger.Debug("Hunter event analysis skipped packet", "error", err)
	}
}
