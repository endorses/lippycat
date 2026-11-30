//go:build hunter || all

package hunter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
)

func (h *Hunter) validateFiniteProcessor() error {
	if !h.captureManager.IsOffline() {
		return nil
	}
	if h.config.ForwardMode != "events" && h.packetSpool == nil && h.bestEffortReplay == nil {
		return errors.New("finite capture requires a packet lifetime producer")
	}
	if h.packetProcessor != nil && h.packetProcessor != h.ownedHTTPProcessor {
		if _, ok := h.packetProcessor.(interface{ FinishCapture(context.Context) error }); !ok {
			return errors.New("finite capture custom processor requires EOF finalization")
		}
		if h.offlinePassCount() > 1 && !h.hasCaptureProtocolPassFactory() {
			return errors.New("repeated capture requires a native protocol pass factory")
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
	if h.packetSpool != nil && !h.packetDestinationStateAllowed(h.packetSpool.Status()) {
		return false
	}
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
	for pass := uint32(1); ; pass++ {
		completion := h.captureManager.Completion()
		sourceErr, outputErr := h.settleFiniteCapturePass(ctx, completion)
		if outputErr != nil {
			return errors.Join(sourceErr, outputErr)
		}
		if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
			if onlyCancellation(sourceErr) {
				return nil
			}
			return sourceErr
		}
		if sourceErr != nil || pass == h.offlinePassCount() {
			return h.publishFinalFiniteCapture(ctx, sourceErr)
		}
		if err := h.advanceFiniteCapturePass(ctx, completion); err != nil {
			failure := fmt.Errorf("prepare finite capture pass %d: %w", pass+1, err)
			if !onlyCancellation(err) {
				h.failPolicyBoundary(failure)
			}
			return failure
		}
	}
}

func (h *Hunter) offlinePassCount() uint32 {
	if h.config.OfflinePasses == nil {
		return 1
	}
	return *h.config.OfflinePasses
}

func (h *Hunter) settleFiniteCapturePass(ctx context.Context, completion *huntercapture.Completion) (error, error) {
	if completion == nil {
		return nil, errors.New("finite capture has no source owner")
	}
	sourceErr := completion.Wait(ctx)
	if ctx.Err() != nil {
		return sourceErr, ctx.Err()
	}
	retire := true
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
		ctx = h.shutdownDrainContext(ctx)
		retire = false
	}
	// Completion joins readers and closes only their inputs. Protocol workers
	// and the final partial batch still belong to the lifetime producer.
	if h.config.ForwardMode == "events" {
		if err := h.completeFiniteEventOutput(ctx); err != nil {
			return sourceErr, err
		}
	} else if h.bestEffortReplay != nil {
		if err := h.finishFiniteBestEffortReplay(ctx); err != nil {
			return sourceErr, fmt.Errorf("finish best-effort file replay: %w", err)
		}
	} else {
		target, err := h.waitReliablePacketProduction(ctx)
		if err != nil {
			return sourceErr, fmt.Errorf("finish finite packet production: %w", err)
		}
		deliver := h.waitReliablePacketRetirement
		if !retire {
			deliver = h.waitReliablePacketDelivery
		}
		if producer := h.reliablePacketProducer(); producer != nil {
			sourceErr = errors.Join(sourceErr, producer.ReliableFiniteProductionError())
		}
		if err := deliver(ctx, target); err != nil {
			return sourceErr, fmt.Errorf("finish finite packet delivery: %w", err)
		}
	}
	return sourceErr, nil
}

func (h *Hunter) publishFinalFiniteCapture(ctx context.Context, sourceErr error) error {
	h.finiteCaptureCompleted.Store(true)
	// Use the existing configured transport operation budget once for the final
	// management round trip, including admission and acknowledgement. Reconnects
	// must not extend it. Source failure remains visible if publication also fails.
	publication, cancel := context.WithCancel(ctx)
	if state := h.shutdown.Load(); state == nil || !state.coordinator.Stopped() {
		cancel()
		publication, cancel = context.WithTimeout(ctx, h.config.SendTimeout)
	}
	defer cancel()
	if err := h.connectionManager.PublishHeartbeat(publication); err != nil {
		return errors.Join(sourceErr, fmt.Errorf("publish final finite capture status: %w", err))
	}
	return sourceErr
}

// The reader and consumer have joined before the pass owner calls this method.
// Sample the drained buffer while it is still addressable, even when the
// entire pass finished between two periodic or transport reports.
func (h *Hunter) prepareNextOfflinePass(ctx context.Context, previous *huntercapture.Completion, joined <-chan struct{}) error {
	h.observeCaptureQueue()
	return h.captureManager.PrepareNextOfflinePass(ctx, previous, joined)
}

// Every pass uses this Hunter and its original authenticated policy owners.
// Only successfully joined source/native/output owners can reach this boundary.
func (h *Hunter) advanceFiniteCapturePass(ctx context.Context, previous *huntercapture.Completion) error {
	h.finitePolicyMu.Lock()
	defer h.finitePolicyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.config.ForwardMode == "events" {
		if err := h.prepareNextOfflinePass(ctx, previous, h.finiteEventPassDone()); err != nil {
			return err
		}
		if err := h.resetOfflineCaptureAnalysis(); err != nil {
			return err
		}
		if err := h.rearmCaptureProtocolPass(ctx); err != nil {
			return err
		}
		if err := h.prepareFiniteEventPass(); err != nil {
			return err
		}
		if err := h.startFiniteCaptureWithAuthority(); err != nil {
			return err
		}
		h.wg.Add(1)
		go func() { defer h.wg.Done(); h.analyzeEvents() }()
		return nil
	}
	if h.bestEffortReplay != nil {
		return h.advanceFiniteBestEffortReplay(ctx, previous)
	}
	producer := h.reliablePacketProducer()
	if producer == nil {
		return errors.New("previous finite packet producer is unavailable")
	}
	// Payload replacement has its own operation budget; it must not renew the
	// registration, signed lease, remote rule expiry or capture authorization.
	operation, cancel := context.WithTimeout(ctx, h.config.SendTimeout)
	defer cancel()
	var nextProducer *forwarding.Manager
	_, err := h.connectionManager.ReplacePacketPass(operation, func(ctx context.Context, _ *forwarding.Manager) error {
		target, err := h.waitReliablePacketProduction(ctx)
		if err != nil {
			return err
		}
		return h.waitReliablePacketRetirement(ctx, target)
	}, func(ctx context.Context) error {
		// Remove the old owner under the LI watcher's operation lock before
		// closing it. New production is published only after native rearming.
		h.installReliablePacketProducer(nil)
		if err := producer.Close(); err != nil {
			return err
		}
		if err := h.prepareNextOfflinePass(ctx, previous, producer.ProductionDone()); err != nil {
			return err
		}
		if err := h.resetOfflineCaptureAnalysis(); err != nil {
			return err
		}
		if err := h.rearmCaptureProtocolPass(ctx); err != nil {
			return err
		}
		var epoch [16]byte
		if _, err := rand.Read(epoch[:]); err != nil {
			return fmt.Errorf("create next packet capture epoch: %w", err)
		}
		previousIdentity := h.packetSpool.Identity()
		if err := h.packetSpool.RotateCaptureEpoch(ctx, hex.EncodeToString(epoch[:])); err != nil {
			return err
		}
		if err := h.packetDelivery.ResetAttemptFrontierAfterRotation(previousIdentity); err != nil {
			return err
		}
		var err error
		nextProducer, err = h.newReliablePacketProducer()
		if err != nil {
			return err
		}
		h.installReliablePacketProducer(nextProducer)
		return nil
	})
	if err != nil {
		return err
	}
	h.launchReliablePacketProducer(nextProducer)
	return h.startFiniteCaptureWithAuthority()
}

// Requires finitePolicyMu. Repetition never installs a new lease or deadline.
func (h *Hunter) startFiniteCaptureWithAuthority() error {
	if err := h.ctx.Err(); err != nil {
		return err
	}
	if !h.filterManager.CaptureAllowed(time.Now()) {
		return errors.New("capture authority is unavailable before finite input activation")
	}
	return h.captureManager.Start(h.filterManager.GetFilters())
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
		return h.startFiniteCaptureWithAuthority()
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
