package source

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

// setPacketMetadata runs outside source, policy and batching locks. Finite
// capture can publish admitted predecessors while waiting, but must never wait
// for its own raw holder or the metadata it is replacing to retire first.
func (s *LocalSource) setPacketMetadata(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
	requested, err := grpcadapter.MetadataReservationBytes(metadata)
	if err != nil {
		return s.metadataAdmissionError(err)
	}
	finite := s.IsFiniteReplay() && s.forwardingPayloadPool != nil
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if finite {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		poolChanged := s.forwardingPayloadPool.Changes()
		_, holderChanged := s.finitePayload.snapshot()
		if finite && requested != 0 {
			bytes, err := s.finiteForwardingRequirement(envelope, requested)
			if err != nil {
				return s.metadataAdmissionError(err)
			}
			if limit := s.forwardingPayloadPool.Snapshot().Limit; bytes > limit {
				return s.metadataAdmissionError(fmt.Errorf("%w: metadata coexistence needs %d bytes, limit %d", ErrFinitePayloadCoexistence, bytes, limit))
			}
		}
		err = grpcadapter.SetMetadataWithPool(envelope, metadata, s.forwardingPayloadPool)
		if !finite || !errors.Is(err, payloadbudget.ErrFull) {
			return s.metadataAdmissionError(err)
		}
		s.sendBatch()
		select {
		case <-poolChanged:
		case <-holderChanged:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Record only after the caller abandons this observation. An admission helper
// may retry, or leave an old metadata reservation available to its caller.
func (s *LocalSource) recordNormalizationFailure(err error, legacyDrop bool) {
	s.stats.counterMu.RLock()
	defer s.stats.counterMu.RUnlock()
	switch {
	case errors.Is(err, errNativeOriginalConversion):
		counterutil.Add(&s.stats.nativeOriginalConversionFailedAttempts, 1, &s.stats.countersSaturated)
	case errors.Is(err, grpcadapter.ErrMetadataEncoding):
		counterutil.Add(&s.stats.forwardingMetadataEncodingErrors, 1, &s.stats.countersSaturated)
	case s.forwardingPayloadPool != nil && errors.Is(err, grpcadapter.ErrMetadataCapacity):
		counterutil.Add(&s.stats.forwardingMetadataRefused, 1, &s.stats.countersSaturated)
	}
	if legacyDrop {
		counterutil.Add(&s.stats.packetsDropped, 1, &s.stats.countersSaturated)
	}
}

func (s *LocalSource) metadataAdmissionError(err error) error {
	if s.forwardingPayloadPool != nil && !errors.Is(err, grpcadapter.ErrMetadataCapacity) && (payloadbudget.IsCapacityError(err) || errors.Is(err, ErrFinitePayloadCoexistence)) {
		err = fmt.Errorf("%w: %w", grpcadapter.ErrMetadataCapacity, err)
	}
	if err == nil || !s.IsFiniteReplay() || !errors.Is(err, payloadbudget.ErrFull) && !errors.Is(err, payloadbudget.ErrTooLarge) && !errors.Is(err, payloadbudget.ErrClosed) && !errors.Is(err, ErrFinitePayloadCoexistence) {
		return err
	}
	s.finitePayloadFailed.Store(true)
	s.recordOfflineError(fmt.Errorf("finite metadata admission: %w", err))
	// As with collector refusal, settle already admitted predecessors before
	// cancellation. Never call publication while holding a producer owner lock.
	s.sendBatch()
	if s.cancel != nil {
		s.cancel()
	}
	return err
}

func (s *LocalSource) finiteForwardingRequirement(envelope *pipeline.PacketEnvelope, nextMetadata uint64) (uint64, error) {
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
	bytes, err := s.finitePayload.unionBytes(arrays...)
	if err != nil {
		return 0, err
	}
	residual := envelope.PreparedMetadataResidualBytes()
	if residual > math.MaxUint64-bytes || nextMetadata > math.MaxUint64-bytes-residual {
		return 0, payloadbudget.ErrTooLarge
	}
	return bytes + residual + nextMetadata, nil
}
