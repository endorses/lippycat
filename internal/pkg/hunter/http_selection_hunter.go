//go:build hunter || all

package hunter

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (h *Hunter) httpPacketSelectionProvider() *HTTPPacketSelectionProvider {
	return NewHTTPPacketSelectionProvider(h.applicationFilter, func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		err := h.forwardRetainedPacket(info, metadata, guard, release)
		if errors.Is(err, forwarding.ErrCaptureProvenance) {
			return errors.Join(httpcapture.ErrHTTPSelectionRejected, err)
		}
		return err
	}, h.RecordHTTPLoss)
}

func (h *Hunter) HTTPSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	return (&HTTPPacketSelectionProvider{filter: h.applicationFilter}).HTTPSnapshotSelectionBudget(info, limit)
}
func (h *Hunter) SnapshotHTTPSelection(info capture.PacketInfo, limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	return (&HTTPPacketSelectionProvider{filter: h.applicationFilter}).SnapshotHTTPSelection(info, limit)
}
func (h *Hunter) SelectHTTPContribution(snapshot, common httpcapture.HTTPSelectionSnapshot, completed *types.HTTPMetadata) (httpcapture.HTTPSelectedContribution, error) {
	return h.httpPacketSelectionProvider().SelectHTTPContribution(snapshot, common, completed)
}
func (h *Hunter) SelectHTTPOriginal(snapshot httpcapture.HTTPSelectionSnapshot) (httpcapture.HTTPSelectedContribution, error) {
	return h.httpPacketSelectionProvider().SelectHTTPOriginal(snapshot)
}
func (h *Hunter) HTTPOriginalOwnersBudget(snapshot httpcapture.HTTPSelectionSnapshot, count int) (int, error) {
	return (&HTTPPacketSelectionProvider{filter: h.applicationFilter}).HTTPOriginalOwnersBudget(snapshot, count)
}
func (h *Hunter) SelectHTTPOriginalOwners(snapshot httpcapture.HTTPSelectionSnapshot, owners []httpcapture.HTTPOwnerSelection, limit int) (httpcapture.HTTPSelectedContribution, error) {
	return h.httpPacketSelectionProvider().SelectHTTPOriginalOwners(snapshot, owners, limit)
}

var _ httpcapture.HTTPSelectionProvider = (*Hunter)(nil)
var _ httpcapture.HTTPOriginalSelectionProvider = (*Hunter)(nil)
var _ httpcapture.HTTPGroupedSelectionBudgetProvider = (*Hunter)(nil)
var _ httpcapture.HTTPGroupedSelectionProvider = (*Hunter)(nil)
