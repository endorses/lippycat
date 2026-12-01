//go:build hunter || all

package forwarding

import (
	"errors"
	"fmt"
	"math"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

// The caller owns the sole raw holder until this function returns. Every try
// revalidates the observed selection. A pool wait and the publication of
// accepted predecessors happen without holding the processing/policy lock.
func (m *Manager) admitFiniteRaw(buffer *capture.PacketBuffer, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) {
	prepared := false
	prepare := func() error {
		if prepared {
			return nil
		}
		if err := m.checkFiniteRawCoexistence(buffer, envelope, metadata); err != nil {
			return stagingPayloadError{err}
		}
		if metadata != nil {
			if err := grpcadapter.SetMetadataWithPool(envelope, metadata, m.config.ForwardingPayloadPool); err != nil {
				return fmt.Errorf("normalize observed packet metadata: %w", err)
			}
			envelope.Stages = envelope.Stages.With(pipeline.StageDetected).With(pipeline.StageAnalyzed)
		}
		prepared = true
		return nil
	}
	for {
		changed := m.config.ForwardingPayloadPool.Changes()
		full, err := m.tryAddFiniteRaw(envelope, prepare)
		if err == nil {
			if full {
				m.SendBatch()
			}
			return
		}
		if errors.Is(err, payloadbudget.ErrFull) && buffer.FiniteForwardingPressure() != nil {
			m.SendBatch()
			select {
			case <-changed:
				continue
			case <-m.connCtx.Done():
				err = m.connCtx.Err()
			}
		}
		if !errors.Is(err, ErrCaptureProvenance) {
			m.markFiniteReplayProductionIncomplete(err)
			m.recordFiniteAdmissionFailure(err)
			logger.Error("Failed to admit finite raw packet", "error", err)
		}
		envelope.ReleaseLocalSelection()
		envelope.ReleasePreparedMetadata()
		return
	}
}

func (m *Manager) tryAddFiniteRaw(envelope *pipeline.PacketEnvelope, prepare func() error) (bool, error) {
	m.processingMu.Lock()
	defer m.processingMu.Unlock()
	if err := m.connCtx.Err(); err != nil {
		return false, err
	}
	if !m.allowSelectedProduct(envelope) {
		return false, ErrCaptureProvenance
	}
	return m.tryAddObservedPacket(envelope, prepare, nil, true)
}

func (m *Manager) checkFiniteRawCoexistence(buffer *capture.PacketBuffer, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
	pool := m.config.ForwardingPayloadPool
	if pool == nil {
		return nil
	}
	next, err := grpcadapter.MetadataReservationBytes(metadata)
	if err != nil {
		return fmt.Errorf("normalize observed packet metadata: %w", err)
	}
	evidenceBytes, err := envelope.CaptureEvidenceAdmissionBytes()
	if err != nil {
		return fmt.Errorf("reserve selection evidence: %w", err)
	}
	for _, bytes := range []uint64{evidenceBytes, uint64(len(m.capturePolicy))} {
		if bytes > math.MaxUint64-next {
			return fmt.Errorf("normalize observed packet metadata and selection evidence: %w", payloadbudget.ErrTooLarge)
		}
		next += bytes
	}
	arrays := [][]byte{envelope.Data}
	if backing := envelope.PhysicalBacking(); backing != nil {
		arrays = append(arrays, backing.Data())
	}
	if envelope.RADIUS != nil {
		arrays = append(arrays, envelope.RADIUS.Packet)
	}
	if envelope.Metadata != nil {
		arrays = append(arrays, envelope.Metadata.Payload)
	}
	bytes, err := buffer.FiniteForwardingUnion(arrays...)
	if err != nil {
		return err
	}
	residual := envelope.PreparedMetadataResidualBytes()
	limit := pool.Snapshot().Limit
	if residual > math.MaxUint64-bytes || next > math.MaxUint64-bytes-residual || bytes+residual+next > limit {
		if next != 0 {
			return fmt.Errorf("normalize observed packet metadata with its raw backing within %d bytes: %w", limit, payloadbudget.ErrTooLarge)
		}
		return fmt.Errorf("reserve selected packet payload with its raw backing within %d bytes: %w", limit, payloadbudget.ErrTooLarge)
	}
	return nil
}
