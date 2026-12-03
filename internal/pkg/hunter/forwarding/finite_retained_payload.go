//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

type finitePacketPublisher interface {
	SetFinitePublication(bool)
	DrainFinitePublication(context.Context)
}

// A TCP parser can release earlier SIP messages when it observes a later
// timestamp. Publish those messages before aging their selection evidence.
type finiteReplayClock interface {
	PrepareFiniteReplayObservation(context.Context, time.Time) error
	CommitFiniteReplayObservation(time.Time) error
	FinitePublicationError() error
}

// The synchronous drainer is the sole consumer of this buffer's raw holder.
// Asynchronous native workers can wait for unrelated raw holders to retire.
type finiteRawHolderKey struct{}

// Release the observation and policy locks before the caller drains native
// output. The caller rechecks this generation before processing the new record.
func (m *Manager) advanceFinitePublisher(observer replayObservationProcessor, at time.Time) (generation uint64, retired bool, err error) {
	m.replayObservationMu.Lock()
	defer m.replayObservationMu.Unlock()
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	if m.processingClosed() {
		return 0, true, nil
	}
	release, current := m.borrowCaptureProducer()
	if !current {
		return 0, true, nil
	}
	defer release()
	if !m.allowCaptureInput() {
		return 0, false, nil
	}
	if _, ok := observer.(finiteReplayClock); ok {
		// The assembler may release more messages than its sink queue can
		// hold. The caller joins it with a concurrent drain after unlocking.
		return m.captureGeneration, false, nil
	}
	return m.captureGeneration, false, m.advanceNativeReplayObservation(observer, at)
}

// PublishDetachedRetainedPacket consumes a selected original whose caller owns
// its input and metadata through this call. The ordered native caller must hold
// no parser or policy locks. Each attempt rechecks the original authority.
func (m *Manager) PublishDetachedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
	return m.publishDetachedRetainedPacket(ctx, envelope, metadata, false)
}

// PublishMatchedRetainedPacket records an independently selected native original
// at staging admission. A nil context selects immediate, nonwaiting publication.
func (m *Manager) PublishMatchedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
	if ctx == nil {
		return m.publishImmediateRetainedPacket(envelope, metadata, true)
	}
	return m.publishDetachedRetainedPacket(ctx, envelope, metadata, true)
}

func (m *Manager) publishImmediateRetainedPacket(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata, recordMatch bool) error {
	full, err := m.tryAddObservedPacket(envelope, func() error {
		if err := grpcadapter.SetMetadataWithPool(envelope, metadata, m.config.ForwardingPayloadPool); err != nil {
			return fmt.Errorf("normalize retained packet metadata: %w", err)
		}
		return nil
	}, nil, observedAdmission{recordMatch: recordMatch})
	if err != nil && envelope != nil && envelope.ReleaseSIPResult != nil {
		envelope.ReleaseForwardingPayload()
	}
	if full {
		m.SendBatch()
	}
	return err
}

func (m *Manager) publishDetachedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata, recordMatch bool) error {
	if envelope != nil && (!m.config.PreserveTCPOriginals && (len(envelope.TCPOriginals) != 0 || len(envelope.TCPOriginalOrdinals) != 0) ||
		!m.config.PreserveFragmentedTCPOriginals && len(envelope.TCPOriginalFragmentCompletions) != 0) {
		envelope.ReleaseLocalSelection()
		envelope.ReleaseForwardingPayload()
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if !m.usesFinitePublication() {
		return m.publishImmediateRetainedPacket(envelope, metadata, recordMatch)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.connCtx, cancel)
	defer stop()
	if m.connCtx.Err() != nil {
		cancel()
	}
	pool := m.config.ForwardingPayloadPool
	reserve := func(policy *pipeline.BatchCapturePolicy) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := grpcadapter.ReservePacketWithMetadataAndPolicy(envelope, metadata, pool, policy)
		if errors.Is(err, payloadbudget.ErrFull) {
			if buffer, ok := ctx.Value(finiteRawHolderKey{}).(*capture.PacketBuffer); ok {
				if impossible := m.checkFiniteRawCoexistence(buffer, envelope, metadata); impossible != nil {
					return impossible
				}
			}
		}
		return err
	}
	for {
		changed := pool.Changes()
		full, err := m.tryPublishDetachedRetainedPacket(ctx, envelope, reserve, recordMatch)
		if err == nil {
			if full {
				return m.sealBatch(ctx)
			}
			return nil
		}
		if errors.Is(err, payloadbudget.ErrFull) {
			err = m.sealBatch(ctx)
			if err == nil {
				select {
				case <-changed:
					continue
				case <-ctx.Done():
					err = ctx.Err()
				}
			}
		}
		if !errors.Is(err, ErrCaptureProvenance) {
			m.markFiniteReplayProductionIncomplete(err)
			m.recordFiniteAdmissionFailure(err)
		}
		envelope.ReleaseLocalSelection()
		if envelope != nil && (envelope.ReleaseRetainedPacket != nil || envelope.ReleaseSIPResult != nil) {
			envelope.ReleaseForwardingPayload()
		} else {
			envelope.ReleasePreparedMetadata()
		}
		return err
	}
}

func (m *Manager) tryPublishDetachedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, reserve func(*pipeline.BatchCapturePolicy) error, recordMatch bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !m.allowSelectedProduct(envelope) {
		return false, ErrCaptureProvenance
	}
	return m.tryAddObservedPacket(envelope, nil, reserve, observedAdmission{retrying: true, recordMatch: recordMatch})
}

// A finite caller already owns this selected envelope while waiting to stage
// it. Count refusals here when the gate identifies their cause.
func (m *Manager) allowSelectedProduct(envelope *pipeline.PacketEnvelope) bool {
	decision := m.productionDecision()
	if decision == ProductionAdmitted {
		return true
	}
	if envelope == nil {
		return false
	}
	switch decision {
	case ProductionShutdown:
		if recorder, ok := m.statsCollector.(interface{ RecordUnassignedShutdownDiscard(uint64) }); ok {
			recorder.RecordUnassignedShutdownDiscard(1)
		}
	case ProductionDestinationRefused:
		if recorder, ok := m.statsCollector.(interface{ RecordRawDestinationRefusedPacketProducts(uint64) }); ok {
			recorder.RecordRawDestinationRefusedPacketProducts(1)
		}
	}
	return false
}
