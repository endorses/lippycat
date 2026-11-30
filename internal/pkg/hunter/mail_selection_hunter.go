//go:build hunter || all

package hunter

import (
	"context"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (h *Hunter) mailPacketSelectionProvider() *MailPacketSelectionProvider {
	provider := NewMailPacketSelectionProvider(h.applicationFilter, func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		return h.forwardRetainedPacket(info, metadata, guard, release)
	}, h.RecordEmailLoss)
	if h.bestEffortReplay != nil {
		provider.publishDetached = func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
			return h.forwardRetainedPacketWithContext(ctx, info, metadata, guard, release)
		}
	}
	return provider
}
func (h *Hunter) MailSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	return (&MailPacketSelectionProvider{filter: h.applicationFilter}).MailSnapshotSelectionBudget(info, limit)
}
func (h *Hunter) SnapshotMailSelection(info capture.PacketInfo, limit int) (email.MailSelectionSnapshot, error) {
	return (&MailPacketSelectionProvider{filter: h.applicationFilter}).SnapshotMailSelection(info, limit)
}
func (h *Hunter) SelectMailContribution(snapshot, common email.MailSelectionSnapshot, completed *types.EmailMetadata) (email.MailSelectedContribution, error) {
	return h.mailPacketSelectionProvider().SelectMailContribution(snapshot, common, completed)
}
func (h *Hunter) SelectMailOriginal(snapshot email.MailSelectionSnapshot) (email.MailSelectedContribution, error) {
	return h.mailPacketSelectionProvider().SelectMailOriginal(snapshot)
}
func (h *Hunter) MailOriginalOwnersBudget(snapshot email.MailSelectionSnapshot, count int) (int, error) {
	return (&MailPacketSelectionProvider{filter: h.applicationFilter}).MailOriginalOwnersBudget(snapshot, count)
}
func (h *Hunter) SelectMailOriginalOwners(snapshot email.MailSelectionSnapshot, owners []email.MailOwnerSelection, limit int) (email.MailSelectedContribution, error) {
	return h.mailPacketSelectionProvider().SelectMailOriginalOwners(snapshot, owners, limit)
}

func (h *Hunter) forwardSelectedEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection mailPacketSelection, guard func() bool, release ...func()) error {
	var done func()
	if len(release) > 0 {
		done = release[0]
	}
	return h.mailPacketSelectionProvider().forwardSelectedEmailPacket(info, metadata, selection, guard, done)
}
