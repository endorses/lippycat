//go:build hunter || all

package hunter

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

func (h *Hunter) observeDNSPacketMessage(message dnscapture.PacketMessage) {
	if h.dnsProcessor != nil {
		// A delayed native callback can arrive before the replacement's first
		// packet has carried the joined source boundary through forwarding.
		if h.captureManager != nil {
			h.dnsProcessor.AdvanceCaptureBoundary(h.captureManager.CaptureReopenBoundary())
		}
		h.dnsProcessor.AnalyzeMessage(message)
	}
}

func (h *Hunter) dnsPacketSelectionProvider() *DNSPacketSelectionProvider {
	publish := func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		err := h.forwardRetainedPacketWithContext(ctx, info, metadata, guard, release)
		if errors.Is(err, forwarding.ErrCaptureProvenance) {
			return errors.Join(dnscapture.ErrPacketSelectionRejected, err)
		}
		if err == nil && h.statsCollector != nil {
			h.statsCollector.IncrementMatched()
		}
		return err
	}
	provider := NewDNSPacketSelectionProvider(h.applicationFilter, nil, h.observeDNSPacketMessage, func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		return publish(nil, info, metadata, guard, release)
	}, h.RecordDNSLoss)
	if h.bestEffortReplay != nil {
		provider.publishDetached = publish
	}
	return provider
}

func (h *Hunter) DNSPacketSnapshotBudget(info capture.PacketInfo, limit int) (int, error) {
	return (&DNSPacketSelectionProvider{filter: h.applicationFilter}).DNSPacketSnapshotBudget(info, limit)
}
func (h *Hunter) SnapshotDNSPacket(info capture.PacketInfo, limit int) (dnscapture.PacketSelectionSnapshot, error) {
	return (&DNSPacketSelectionProvider{filter: h.applicationFilter}).SnapshotDNSPacket(info, limit)
}
func (h *Hunter) DNSMessageProofBudget(snapshot dnscapture.PacketSelectionSnapshot, limit int) (int, error) {
	return (&DNSPacketSelectionProvider{filter: h.applicationFilter}).DNSMessageProofBudget(snapshot, limit)
}
func (h *Hunter) SelectDNSMessage(snapshot dnscapture.PacketSelectionSnapshot, message dnscapture.PacketMessage, limit int) (dnscapture.PacketMessageProof, error) {
	return (&DNSPacketSelectionProvider{filter: h.applicationFilter, observe: h.observeDNSPacketMessage}).SelectDNSMessage(snapshot, message, limit)
}
func (h *Hunter) DNSOriginalOwnersBudget(snapshot dnscapture.PacketSelectionSnapshot, count, limit int) (int, error) {
	return (&DNSPacketSelectionProvider{filter: h.applicationFilter}).DNSOriginalOwnersBudget(snapshot, count, limit)
}
func (h *Hunter) SelectDNSOriginalOwners(snapshot dnscapture.PacketSelectionSnapshot, owners []dnscapture.PacketMessageProof, limit int) (dnscapture.PacketSelectedContribution, error) {
	return h.dnsPacketSelectionProvider().SelectDNSOriginalOwners(snapshot, owners, limit)
}
func (h *Hunter) RecordDNSLoss(_ string, packets uint64) {
	if h.statsCollector != nil {
		h.statsCollector.RecordDNSPacketAnalysisLoss(packets)
	}
}

func (h *Hunter) enableReportingDNSPacketOwner(processor forwarding.PacketProcessor) {
	owner, ok := processor.(interface {
		DNSPacketLossReporter() dnscapture.PacketLossReporter
	})
	if ok && owner.DNSPacketLossReporter() == h {
		h.statsCollector.EnableDNSPacketLoss()
	}
}

var _ dnscapture.PacketSelectionProvider = (*Hunter)(nil)
