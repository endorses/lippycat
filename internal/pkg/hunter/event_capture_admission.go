//go:build hunter || all

package hunter

import (
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

// analyzeEventPacket acquires the analysis/publication boundary AFTER dequeue.
// A dequeued packet is invisible to queue draining; its physical capture epoch
// must still belong to the active capture before it can mutate replacement state.
func (h *Hunter) analyzeEventPacket(info capture.PacketInfo) {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	scope := info.ObservationScope
	stamped := capture.PacketObservationScope(info.Packet)
	if !scope.Available() {
		scope = stamped
	}
	if h.captureManager == nil || scope.NodeID() != h.config.HunterID ||
		!h.captureManager.OwnsCaptureEpoch(scope.CaptureEpoch()) ||
		stamped.Available() && stamped.CaptureEpoch() != scope.CaptureEpoch() {
		h.statsCollector.IncrementDropped(1)
		return
	}
	h.advanceEventObservation(info)
	// A physical epoch is correlation identity, not an authorization lease.
	if h.filterManager == nil || !h.filterManager.CaptureAllowed(time.Now()) {
		h.statsCollector.IncrementDropped(1)
		return
	}
	if h.eventRuntime == nil {
		h.statsCollector.IncrementDropped(1)
		h.statsCollector.IncrementAnalysisLoss(1)
		return
	}
	if h.httpEventSelector != nil || h.dnsEventSelector != nil || h.tlsEventSelector != nil {
		// HTTP/DNS/TLS selection runs on completed messages. All capture-eligible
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
	var before uint64
	boundedHTTP := h.config.HTTPEvents != nil && h.config.HTTPEvents.MaxRetainedBytes > 0
	boundedDNS := h.config.DNSEvents != nil && h.config.DNSEvents.MaxRetainedBytes > 0
	boundedTLS := h.config.TLSEvents != nil
	if boundedTLS {
		before = h.eventRuntime.ReassemblyRetentionStats().Rejected
	} else if boundedHTTP {
		before = h.eventRuntime.HTTPRetentionStats().Rejected
	} else if boundedDNS {
		before = h.eventRuntime.DNSRetentionStats().Rejected
	}
	err := h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: h.config.HunterID, CaptureSource: h.config.HunterID, InterfaceName: info.Interface, CaptureScope: events.CaptureScopeFiltered}, info)
	var refused uint64
	if boundedTLS {
		refused = h.eventRuntime.ReassemblyRetentionStats().Rejected - before
	} else if boundedHTTP {
		refused = h.eventRuntime.HTTPRetentionStats().Rejected - before
	} else if boundedDNS {
		refused = h.eventRuntime.DNSRetentionStats().Rejected - before
	}
	if boundedHTTP || boundedDNS || boundedTLS {
		// Refused analysis reservations are not missing kernel packets, messages or
		// fabricated event sequence ranges. The concrete profiles are exclusive.
		h.statsCollector.IncrementAnalysisLoss(refused)
	}
	if err != nil {
		h.statsCollector.IncrementDropped(1)
		if refused == 0 {
			h.statsCollector.IncrementAnalysisLoss(1)
		}
		logger.Debug("Hunter event analysis skipped packet", "error", err)
	}
}
