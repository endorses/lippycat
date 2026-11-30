//go:build hunter || all

package hunter

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync/atomic"

	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
)

// The file pass owns the producer and stream identity. A joined payload-only
// reconnect may replace the sender without touching either or rewinding input.
type finiteBestEffortReplay struct {
	queue    *forwarding.FiniteReplayQueue
	identity atomic.Pointer[packetwire.BestEffortReplayIdentity]
}

func (h *Hunter) bestEffortReplayOffer() func() (packetwire.BestEffortReplayIdentity, error) {
	if h.bestEffortReplay == nil {
		return nil
	}
	return func() (packetwire.BestEffortReplayIdentity, error) {
		if identity := h.bestEffortReplay.identity.Load(); identity != nil {
			return *identity, nil
		}
		return packetwire.BestEffortReplayIdentity{}, errors.New("best-effort file pass identity is unavailable")
	}
}

func (h *Hunter) startPacketProducer() error {
	if h.bestEffortReplay == nil {
		if err := h.startReliablePacketProducer(); err != nil {
			return fmt.Errorf("start reliable raw producer: %w", err)
		}
		return nil
	}
	producer, err := h.newFiniteBestEffortProducer()
	if err != nil {
		return fmt.Errorf("start best-effort file producer: %w", err)
	}
	h.installReliablePacketProducer(producer)
	h.launchReliablePacketProducer(producer)
	return nil
}

func (h *Hunter) newFiniteBestEffortProducer() (*forwarding.Manager, error) {
	// These transport labels are independent of the capture manager's physical
	// epoch and remain fixed until both source and receiver have retired.
	identity := packetwire.BestEffortReplayIdentity{ProducerSessionID: rand.Text(), CaptureEpoch: rand.Text()}
	if _, err := identity.OpenBatch(h.config.HunterID); err != nil {
		return nil, err
	}
	config := h.packetForwardingConfig()
	config.FiniteReplayQueue = h.bestEffortReplay.queue
	// A fresh producer generation fences delayed callbacks from the preceding
	// physical pass. Its signed policy bytes and deadlines remain run-owned.
	config.CapturePolicyState = &forwarding.CapturePolicyState{}
	producer, err := forwarding.NewChecked(config, h.statsCollector, h.captureManager, h.ctx, h.batchQueue)
	if err != nil {
		return nil, fmt.Errorf("construct best-effort file producer: %w", err)
	}
	h.configurePacketProcessor(producer)
	h.bestEffortReplay.identity.Store(&identity)
	return producer, nil
}

func (h *Hunter) finishFiniteBestEffortReplay(ctx context.Context) error {
	producer := h.reliablePacketProducer()
	if producer == nil || h.connectionManager == nil {
		return forwarding.ErrDeliveryIncomplete
	}
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := h.terminalError(); err != nil {
		return err
	}
	if err := producer.FreezeFinitePass(ctx); err != nil {
		return err
	}
	return h.connectionManager.FinishBestEffortReplayDelivery(ctx)
}

// advanceFiniteBestEffortReplay joins the old sender before publishing new
// labels. The same registration, filter authority and pacing remain run-owned.
// The caller holds finitePolicyMu and has joined the previous source.
func (h *Hunter) advanceFiniteBestEffortReplay(ctx context.Context, previous *huntercapture.Completion) error {
	producer := h.reliablePacketProducer()
	if producer == nil {
		return errors.New("previous best-effort file producer is unavailable")
	}
	operation, cancel := context.WithTimeout(ctx, h.config.SendTimeout)
	defer cancel()
	var next *forwarding.Manager
	_, err := h.connectionManager.ReplacePacketPass(operation, func(ctx context.Context, _ *forwarding.Manager) error {
		return h.finishFiniteBestEffortReplay(ctx)
	}, func(ctx context.Context) error {
		h.installReliablePacketProducer(nil)
		if err := producer.Close(); err != nil {
			return err
		}
		if err := h.captureManager.PrepareNextOfflinePass(ctx, previous, producer.ProductionDone()); err != nil {
			return err
		}
		if err := h.resetOfflineCaptureAnalysis(); err != nil {
			return err
		}
		if err := h.rearmCaptureProtocolPass(ctx); err != nil {
			return err
		}
		var err error
		next, err = h.newFiniteBestEffortProducer()
		if err != nil {
			return err
		}
		h.installReliablePacketProducer(next)
		return nil
	})
	if err != nil {
		return err
	}
	h.launchReliablePacketProducer(next)
	return h.startFiniteCaptureWithAuthority()
}
