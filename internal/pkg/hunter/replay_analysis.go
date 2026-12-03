//go:build hunter || all

package hunter

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
)

// resetOfflineCaptureAnalysis requires the previous native parser, capture
// consumer, selected output and delivery owners to have joined. The run owner
// keeps ingress stopped until it has installed the next producer. Policy,
// remote authority stores, signed deadlines and sender pacing remain run-owned.
// Event runtimes and custom protocol pass factories have their own EOF boundary.
func (h *Hunter) resetOfflineCaptureAnalysis() error {
	if !h.IsOfflineCapture() {
		return errors.New("capture analysis reset requires offline input")
	}
	if h.ctx == nil {
		return errors.New("capture analysis reset requires a run context")
	}
	if err := h.ctx.Err(); err != nil {
		return err
	}
	if h.ownedHTTPProcessor != nil && h.config.HTTPPacketProcessorFactory == nil {
		return errors.New("HTTP capture analysis reset requires its configured factory")
	}
	// Stop callback production before resetting the clock shared with detection.
	hadDNS := h.dnsProcessor != nil
	if hadDNS {
		h.dnsProcessor.Stop()
	}
	var clock *observationclock.Clock
	if h.applicationFilter != nil {
		if err := h.applicationFilter.ResetCaptureAnalysis(); err != nil {
			return fmt.Errorf("reset replay application analysis: %w", err)
		}
		h.applicationFilter.mu.RLock()
		clock = h.applicationFilter.detector.ObservationClock()
		h.applicationFilter.mu.RUnlock()
	} else {
		clock = observationclock.NewReplay()
	}
	if err := h.radiusProcessor.ResetDomain(clockdomain.Replay); err != nil {
		return fmt.Errorf("reset replay RADIUS analysis: %w", err)
	}
	if hadDNS {
		enabled := h.config.EventAnalysis != nil && h.config.EventAnalysis.EffectiveDNS().DetectTunneling
		h.dnsProcessor = NewDNSProcessorWithObservationClock(enabled, clock)
	}
	if old := h.ownedHTTPProcessor; old != nil {
		old.Close()
		h.ownedHTTPProcessor = nil
		replace := h.packetProcessor == old
		if replace {
			h.packetProcessor = nil
		}
		next, err := h.config.HTTPPacketProcessorFactory(h.ctx, h)
		if err == nil && next == nil {
			err = errors.New("HTTP packet processor factory returned nil")
		}
		if err == nil && next == old {
			err = errors.New("HTTP packet processor factory returned its retired owner")
		}
		if err == nil {
			err = h.ctx.Err()
		}
		if err != nil {
			if next != nil {
				next.Close()
			}
			return fmt.Errorf("recreate replay HTTP analysis: %w", err)
		}
		h.ownedHTTPProcessor = next
		if replace {
			h.SetPacketProcessor(next)
		}
	}
	return h.ctx.Err()
}
