//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func (n *NodesView) renderQueuedBoundaryRefusals() string {
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	count := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.QueuedBoundaryRefusedPacketProductsKnown {
		count = fmt.Sprint(h.QueuedBoundaryRefusedPacketProducts)
	}
	handoff := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.BestEffortHandedOffPacketProductsKnown {
		handoff = fmt.Sprint(h.BestEffortHandedOffPacketProducts)
	}
	destinationRefusals := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.RawDestinationRefusedPacketProductsKnown {
		destinationRefusals = fmt.Sprint(h.RawDestinationRefusedPacketProducts)
	}
	selected := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.SelectedPacketProductsKnown {
		selected = fmt.Sprint(h.SelectedPacketProducts)
	}
	available := !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported)
	lines := []string{
		"Selected packet products: " + selected,
		"Best-effort handed-off packet products: " + handoff,
		"Successful local Send; not remote receipt/custody; legacy forwarded subset.",
		"Raw destination refused packet products: " + destinationRefusals,
		"Reliable raw destination policy refusals before raw identity assignment.",
		"Prequeue boundary refused packet products: " + stageProductCount(h.PrequeueBoundaryRefusedPacketProducts, available && h.PrequeueBoundaryRefusedPacketProductsKnown),
		"Queued-boundary refused packet products: " + count,
		"Queued validation refusals outside ordinary selection revalidation.",
		"Nonadditive legacy dropped subset; not unique packet loss or custody.",
		"Shutdown discarded packet products: " + stageProductCount(h.ShutdownDiscardedPacketProducts, available && h.ShutdownDiscardedPacketProductsKnown),
		"Manager-retirement discarded packet products: " + stageProductCount(h.ManagerRetirementDiscardedPacketProducts, available && h.ManagerRetirementDiscardedPacketProductsKnown),
		"Peer representation refused packet products: " + stageProductCount(h.ForwardingRepresentationRefusedPacketProducts, available && h.ForwardingRepresentationRefusedPacketProductsKnown),
		"Best-effort discards without a stream (packet products): " + stageProductCount(h.BestEffortNoStreamPacketProducts, available && h.BestEffortNoStreamPacketProductsKnown),
		"Best-effort encoding or validation discards (packet products): " + stageProductCount(h.BestEffortEncodingErrorPacketProducts, available && h.BestEffortEncodingErrorPacketProductsKnown),
		"Best-effort disk write failures (packet products): " + stageProductCount(h.BestEffortDiskWriteFailedPacketProducts, available && h.BestEffortDiskWriteFailedPacketProductsKnown),
		"Best-effort disk capacity refusals (packet products): " + stageProductCount(h.BestEffortDiskCapacityRefusedPacketProducts, available && h.BestEffortDiskCapacityRefusedPacketProductsKnown),
		"DNS packet analysis lost originals (records): " + stageProductCount(h.DnsAnalysisLostOriginalRecords, available && h.DnsAnalysisLostOriginalRecordsKnown),
		"HTTP/email/TLS packet analysis lost originals (records): " + stageProductCount(h.PacketAnalysisLostOriginalRecords, available && h.PacketAnalysisLostOriginalRecordsKnown),
		"Best-effort disk replay discarded packet products: " + stageProductCount(h.BestEffortDiskReplayDiscardedPacketProducts, available && h.BestEffortDiskReplayDiscardedPacketProductsKnown),
		"Forwarding payload capacity refusals (packet products): " + stageProductCount(h.ForwardingPayloadRefusedPacketProducts, available && h.ForwardingPayloadRefusedPacketProductsKnown),
		"Forwarding metadata capacity refusals (packet products): " + stageProductCount(h.ForwardingMetadataRefusedPacketProducts, available && h.ForwardingMetadataRefusedPacketProductsKnown),
		"Native analysis lost original records: " + stageProductCount(h.NativeAnalysisLostOriginalRecords, available && h.NativeAnalysisLostOriginalRecordsKnown),
		"Forwarding metadata encoding errors (packet products): " + stageProductCount(h.ForwardingMetadataEncodingErrorPacketProducts, available && h.ForwardingMetadataEncodingErrorPacketProductsKnown),
		"Native original conversion failures (attempts): " + stageProductCount(h.NativeOriginalConversionFailedAttempts, available && h.NativeOriginalConversionFailedAttemptsKnown),
		"Native SIP metadata retention refusals (packet products): " + stageProductCount(h.NativeSIPMetadataRetentionRefusedPacketProducts, available && h.NativeSIPMetadataRetentionRefusedPacketProductsKnown),
		"Application-filter exclusions (input products): " + stageProductCount(h.ApplicationFilterRejectedPacketProducts, available && h.ApplicationFilterRejectedPacketProductsKnown),
		"Dequeued packet products refused by destination policy: " + stageProductCount(h.CaptureQueueDestinationRefusedPacketProducts, available && h.CaptureQueueDestinationRefusedPacketProductsKnown),
		"Dequeued packet products refused by shutdown: " + stageProductCount(h.CaptureQueueShutdownRefusedPacketProducts, available && h.CaptureQueueShutdownRefusedPacketProductsKnown),
		"Best-effort disk replay discarded records with unknown packet counts: " + stageProductCount(h.BestEffortDiskReplayDiscardedUnknownRecords, available && h.BestEffortDiskReplayDiscardedUnknownRecordsKnown),
		"Best-effort disk shutdown discarded records with unknown packet counts: " + stageProductCount(h.BestEffortDiskShutdownDiscardedUnknownRecords, available && h.BestEffortDiskShutdownDiscardedUnknownRecordsKnown),
		"Best-effort disk route retirement discarded records with unknown packet counts: " + stageProductCount(h.BestEffortDiskRetirementDiscardedUnknownRecords, available && h.BestEffortDiskRetirementDiscardedUnknownRecordsKnown),
		"These discard counts can overlap legacy drop and retirement counters.",
		"Source counter epoch: " + batchReportText(h.CounterEpoch),
		"Cumulative counts saturated (lower bounds): " + batchReportBool(h.CountersSaturated),
	}
	var result strings.Builder
	result.WriteByte('\n')
	for _, line := range lines {
		result.WriteString(nodesview.TruncateString(line, n.width))
		result.WriteByte('\n')
	}
	return result.String()
}
