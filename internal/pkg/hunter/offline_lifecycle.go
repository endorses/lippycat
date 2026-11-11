//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
)

func (h *Hunter) validateFiniteProcessor() error {
	if !h.captureManager.IsOffline() {
		return nil
	}
	if h.config.ForwardMode != "events" && h.packetSpool == nil {
		return errors.New("finite capture requires a reliable packet lifetime producer")
	}
	if h.packetProcessor != nil && h.packetProcessor != h.ownedHTTPProcessor {
		if _, ok := h.packetProcessor.(interface{ FinishCapture(context.Context) error }); !ok {
			return errors.New("finite capture custom processor requires EOF finalization")
		}
	}
	return nil
}

// A reader fault ends input, not the lifetime of already accepted processing or
// delivery. Terminal storage, policy and transport failures retain failTerminal.
func (h *Hunter) recordFiniteSourceFault(err error) {
	if err == nil || onlyCancellation(err) {
		return
	}
	h.healthMu.Lock()
	if h.sourceFault == nil {
		h.sourceFault = err
	}
	h.healthMu.Unlock()
}

func (h *Hunter) hasFiniteSourceFault() bool {
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return h.sourceFault != nil
}

// Readiness observes input lifetime separately from capture identity. Originals
// queued before EOF retain their epoch and authority while downstream work drains.
func (h *Hunter) captureReadyForStatus() bool {
	if h.captureManager.ActiveCaptureEpoch() == "" {
		return false
	}
	if h.captureManager.IsOffline() {
		if completion := h.captureManager.Completion(); completion != nil {
			select {
			case <-completion.Done():
				return false
			default:
			}
		}
	}
	return true
}

func (h *Hunter) completeFiniteCapture(ctx context.Context) error {
	completion := h.captureManager.Completion()
	if completion == nil {
		return errors.New("finite capture has no source owner")
	}
	sourceErr := completion.Wait(ctx)
	if ctx.Err() != nil {
		return errors.Join(sourceErr, ctx.Err())
	}
	// Completion joins readers and closes only their inputs. Protocol workers
	// and the final partial batch still belong to the lifetime producer.
	if h.config.ForwardMode == "events" {
		if err := h.completeFiniteEventOutput(ctx); err != nil {
			return errors.Join(sourceErr, err)
		}
	} else {
		target, err := h.waitReliablePacketProduction(ctx)
		if err != nil {
			return errors.Join(sourceErr, fmt.Errorf("finish finite packet production: %w", err))
		}
		if err := h.waitReliablePacketDelivery(ctx, target); err != nil {
			return errors.Join(sourceErr, fmt.Errorf("finish finite packet delivery: %w", err))
		}
	}
	h.finiteCaptureCompleted.Store(true)
	// Use the existing configured transport operation budget once for the final
	// management round trip, including admission and acknowledgement. Reconnects
	// must not extend it. Source failure remains visible if publication also fails.
	publication, cancel := context.WithTimeout(ctx, h.config.SendTimeout)
	defer cancel()
	if err := h.connectionManager.PublishHeartbeat(publication); err != nil {
		return errors.Join(sourceErr, fmt.Errorf("publish final finite capture status: %w", err))
	}
	return sourceErr
}

// Control subscriptions can start as readiness is published. Keep their final
// preactivation commit and the chosen file BPF under the same ownership lock.
func (h *Hunter) startCaptureAfterPolicy() error {
	if h.captureManager.IsOffline() {
		h.finitePolicyMu.Lock()
		defer h.finitePolicyMu.Unlock()
		if err := h.ctx.Err(); err != nil {
			return err
		}
	}
	return h.captureManager.Start(h.filterManager.GetFilters())
}

// An active file cursor cannot be replaced by the live restart policy path.
// Refuse before quiescence or semantic mutation; revocation stops old authority
// immediately and leaves any unreceipted durable output recoverable.
func (h *Hunter) refuseFinitePolicyReplacement() error {
	if h.captureManager == nil || !h.captureManager.IsOffline() || h.captureManager.Completion() == nil {
		return nil
	}
	err := errors.New("finite capture cannot replace active policy or rewind its input")
	h.failPolicyBoundary(err)
	return err
}
