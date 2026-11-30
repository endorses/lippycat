//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

// PublishDetachedRetainedPacket consumes a selected original whose caller owns
// its input and metadata through this call. The ordered native caller must hold
// no parser or policy locks. Each attempt rechecks the original authority.
func (m *Manager) PublishDetachedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
	if m.config.FiniteReplayQueue == nil {
		full, err := m.AddObservedPacketWithPreparation(envelope, func() error {
			if err := grpcadapter.SetMetadataWithPool(envelope, metadata, m.config.ForwardingPayloadPool); err != nil {
				return fmt.Errorf("normalize retained packet metadata: %w", err)
			}
			return nil
		})
		if full {
			m.SendBatch()
		}
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.connCtx, cancel)
	defer stop()
	if m.connCtx.Err() != nil {
		cancel()
	}
	pool := m.config.ForwardingPayloadPool
	reserve := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return grpcadapter.ReservePacketWithMetadata(envelope, metadata, pool)
	}
	for {
		changed := pool.Changes()
		full, err := m.tryPublishDetachedRetainedPacket(ctx, envelope, reserve)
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
		envelope.ReleaseLocalSelection()
		envelope.ReleasePreparedMetadata()
		if !errors.Is(err, ErrCaptureProvenance) {
			m.markFiniteReplayProductionIncomplete(err)
			m.statsCollector.IncrementDropped(1)
		}
		return err
	}
}

func (m *Manager) tryPublishDetachedRetainedPacket(ctx context.Context, envelope *pipeline.PacketEnvelope, reserve func() error) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !m.allowProduction() {
		return false, ErrCaptureProvenance
	}
	return m.tryAddObservedPacket(envelope, nil, reserve, true)
}
