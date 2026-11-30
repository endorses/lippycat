//go:build hunter || all

package hunter

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
)

func (h *Hunter) tlsPacketSelectionProvider() *TLSPacketSelectionProvider {
	publish := func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		err := h.forwardRetainedPacketWithContext(ctx, info, metadata, guard, release)
		if errors.Is(err, forwarding.ErrCaptureProvenance) {
			return errors.Join(tlscapture.ErrPacketSelectionRejected, err)
		}
		if err == nil && h.statsCollector != nil {
			h.statsCollector.IncrementMatched()
		}
		return err
	}
	provider := NewTLSPacketSelectionProvider(h.applicationFilter, nil, func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		return publish(nil, info, metadata, guard, release)
	}, h.RecordTLSLoss)
	if h.bestEffortReplay != nil {
		provider.publishDetached = publish
	}
	return provider
}
func (h *Hunter) TLSPacketSnapshotBudget(info capture.PacketInfo, limit int) (int, error) {
	return (&TLSPacketSelectionProvider{filter: h.applicationFilter}).TLSPacketSnapshotBudget(info, limit)
}
func (h *Hunter) SnapshotTLSPacket(info capture.PacketInfo, limit int) (tlscapture.PacketSelectionSnapshot, error) {
	return (&TLSPacketSelectionProvider{filter: h.applicationFilter}).SnapshotTLSPacket(info, limit)
}
func (h *Hunter) TLSMessageProofBudget(snapshot tlscapture.PacketSelectionSnapshot, limit int) (int, error) {
	return (&TLSPacketSelectionProvider{filter: h.applicationFilter}).TLSMessageProofBudget(snapshot, limit)
}
func (h *Hunter) SelectTLSMessage(snapshot tlscapture.PacketSelectionSnapshot, message tlscapture.PacketMessage, limit int) (tlscapture.PacketMessageProof, error) {
	return (&TLSPacketSelectionProvider{filter: h.applicationFilter}).SelectTLSMessage(snapshot, message, limit)
}
func (h *Hunter) TLSOriginalOwnersBudget(snapshot tlscapture.PacketSelectionSnapshot, count, limit int) (int, error) {
	return (&TLSPacketSelectionProvider{filter: h.applicationFilter}).TLSOriginalOwnersBudget(snapshot, count, limit)
}
func (h *Hunter) SelectTLSOriginalOwners(snapshot tlscapture.PacketSelectionSnapshot, owners []tlscapture.PacketMessageProof, limit int) (tlscapture.PacketSelectedContribution, error) {
	return h.tlsPacketSelectionProvider().SelectTLSOriginalOwners(snapshot, owners, limit)
}
func (h *Hunter) RecordTLSLoss(_ string, packets uint64) {
	if h.statsCollector != nil {
		h.statsCollector.IncrementAnalysisLoss(1)
		h.statsCollector.IncrementQueueLoss(packets)
	}
}

var _ tlscapture.PacketSelectionProvider = (*Hunter)(nil)
