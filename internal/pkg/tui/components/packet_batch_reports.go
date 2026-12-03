//go:build tui || all

package components

import (
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

// packetBatchReportLines presents one receiver snapshot without combining source
// lifetimes or interpreting an old report as current network/source health.
func packetBatchReportLines(set *management.PacketBatchReportSet) []string {
	if !batchreport.ValidSet(set) {
		return []string{"Last received batch report: unavailable"}
	}
	lines := []string{"Last received batch report — receiver " + sanitizeEventText(set.ReceiverId)}
	if len(set.Reports) == 0 {
		return append(lines, "No received batch reports")
	}
	for _, r := range set.Reports {
		if !batchreport.ValidReport(r) {
			lines = append(lines, "Report: unsupported/unavailable")
			continue
		}
		ingress := map[management.PacketBatchIngress]string{
			management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT: "direct",
			management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY:  "relay",
			management.PacketBatchIngress_PACKET_BATCH_INGRESS_LOCAL:  "local",
		}[r.Ingress]
		replay := map[management.PacketBatchReplay]string{
			management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN:          "unknown",
			management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL:       "historical",
			management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT: "declared current (sender declaration)",
		}[r.Replay]
		lines = append(lines,
			fmt.Sprintf("%s peer %s", ingress, sanitizeEventText(r.PeerId)),
			"Ingress owner epoch: "+sanitizeEventText(r.OwnerEpoch),
			"Source "+sanitizeEventText(r.SourceId),
			"Producer session: "+batchReportText(r.ProducerSessionId),
			fmt.Sprintf("Capture epoch: %s; batch sequence %d", batchReportText(r.CaptureEpoch), r.BatchSequence),
			"Sender creation: "+batchReportTime(r.BatchCreatedNs),
			"Receiver arrival: "+time.Unix(0, r.ReceivedAtNs).UTC().Format(time.RFC3339Nano),
			"Replay qualification: "+replay+"; duplicate: "+batchReportBool(r.Duplicate),
		)
		lines = append(lines, batchStatsReportLines(r.Stats)...)
	}
	return lines
}

func batchReportText(s string) string {
	if s == "" {
		return "unavailable"
	}
	return sanitizeEventText(s)
}
func batchReportTime(ns int64) string {
	if ns == 0 {
		return "unavailable"
	}
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}
func batchReportBool(v *bool) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprint(*v)
}
func batchReportCount(v *uint64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprint(*v)
}

func batchStatsReportLines(s *data.BatchStats) []string {
	if s == nil {
		return []string{"Source batch statistics: unavailable"}
	}
	lines := []string{
		"Source cumulative counter epoch: " + batchReportText(s.CounterEpoch) + "; saturated lower-bound counts: " + batchReportBool(s.CountersSaturated),
		fmt.Sprintf("Captured packets %d; matched packet products %d; legacy dropped aggregate %d", s.TotalCaptured, s.FilteredMatched, s.Dropped),
		fmt.Sprintf("Capture-buffer drops: regular %d, SIP %d; SIP demotions %d (not loss)", s.CaptureBufferRegularDrops, s.CaptureBufferSipDrops, s.CaptureBufferSipDemotions),
		fmt.Sprintf("Legacy post-capture drops %d; queue-refused subset %s (not additive)", s.BatchChannelDrops, batchReportCount(s.BatchQueueRefusedPacketProducts)),
		"Selection-revalidation rejected packet products: " + batchReportCount(s.SelectionRevalidationRejectedPacketProducts) + " (nonadditive legacy dropped subset)",
		"Send-error packet products: " + batchReportCount(s.SendErrorPacketProducts) + " (uncertain RPC outcomes; nonadditive, not unique packet loss)",
		"Observed-capture boundary refused attempts: " + batchReportCount(s.ObservedCaptureBoundaryRefusedAttempts) + " (pre-callback lifetime/policy checks; repeated probes count separately)",
		"Best-effort handed-off packet products: " + batchReportCount(s.BestEffortHandedOffPacketProducts) + " (successful local Send; legacy forwarded subset, not receipt/custody)",
		"Raw destination refused packet products: " + batchReportCount(s.RawDestinationRefusedPacketProducts) + " (reliable raw destination policy before raw identity assignment)",
		"Selected packet products: " + batchReportCount(s.SelectedPacketProducts),
		"Prequeue boundary refused packet products: " + batchReportCount(s.PrequeueBoundaryRefusedPacketProducts) + " (initial forwarding validation; nonadditive legacy dropped subset)",
		"Queued-boundary refused packet products: " + batchReportCount(s.QueuedBoundaryRefusedPacketProducts) + " (queued validation outside ordinary selection revalidation; nonadditive legacy dropped subset)",
		"Boundary refusal attempts are nonadditive with legacy drops, not packet products or unique packet loss.",
		"Shutdown discarded packet products: " + batchReportCount(s.ShutdownDiscardedPacketProducts),
		"Manager-retirement discarded packet products: " + batchReportCount(s.ManagerRetirementDiscardedPacketProducts),
		"Peer representation refused packet products: " + batchReportCount(s.ForwardingRepresentationRefusedPacketProducts),
		"Best-effort discards without a stream (packet products): " + batchReportCount(s.BestEffortNoStreamPacketProducts),
		"Best-effort encoding or validation discards (packet products): " + batchReportCount(s.BestEffortEncodingErrorPacketProducts),
		"Best-effort disk write failures (packet products): " + batchReportCount(s.BestEffortDiskWriteFailedPacketProducts),
		"Best-effort disk capacity refusals (packet products): " + batchReportCount(s.BestEffortDiskCapacityRefusedPacketProducts),
		"DNS packet analysis lost originals (records): " + batchReportCount(s.DnsAnalysisLostOriginalRecords),
		"HTTP/email/TLS packet analysis lost originals (records): " + batchReportCount(s.PacketAnalysisLostOriginalRecords),
		"Best-effort disk replay discarded packet products: " + batchReportCount(s.BestEffortDiskReplayDiscardedPacketProducts),
		"Forwarding payload capacity refusals (packet products): " + batchReportCount(s.ForwardingPayloadRefusedPacketProducts),
		"Forwarding metadata capacity refusals (packet products): " + batchReportCount(s.ForwardingMetadataRefusedPacketProducts),
		"Native analysis lost original records: " + batchReportCount(s.NativeAnalysisLostOriginalRecords) + " (included in legacy drops)",
		"Forwarding metadata encoding errors (packet products): " + batchReportCount(s.ForwardingMetadataEncodingErrorPacketProducts),
		"Native original conversion failures (attempts): " + batchReportCount(s.NativeOriginalConversionFailedAttempts),
		"Native SIP metadata retention refusals (packet products): " + batchReportCount(s.NativeSipMetadataRetentionRefusedPacketProducts),
		"Application-filter exclusions (input products): " + batchReportCount(s.ApplicationFilterRejectedPacketProducts),
		"Dequeued packet products refused by destination policy: " + batchReportCount(s.CaptureQueueDestinationRefusedPacketProducts),
		"Dequeued packet products refused by shutdown: " + batchReportCount(s.CaptureQueueShutdownRefusedPacketProducts),
		"Best-effort disk replay discarded records with unknown packet counts: " + batchReportCount(s.BestEffortDiskReplayDiscardedUnknownRecords),
		"Best-effort disk shutdown discarded records with unknown packet counts: " + batchReportCount(s.BestEffortDiskShutdownDiscardedUnknownRecords),
		"Best-effort disk route retirement discarded records with unknown packet counts: " + batchReportCount(s.BestEffortDiskRetirementDiscardedUnknownRecords),
		"These discard counts can overlap legacy drop and retirement counters.",
		"Selected retirement discards: " + batchReportCount(s.RetirementDiscards) + "; capture-queue retired products: " + batchReportCount(s.CaptureQueueRetiredPacketProducts),
	}
	if s.QueueGaugesAvailable == nil {
		lines = append(lines, "Approximate queue gauges: availability unknown")
	} else if !*s.QueueGaugesAvailable {
		lines = append(lines, "Approximate queue gauges: unavailable")
	} else {
		lines = append(lines, fmt.Sprintf("Approximate queue products len/cap: regular %d/%d; SIP %d/%d; output %d/%d", s.CaptureBufferRegularLen, s.CaptureBufferRegularCapacity, s.CaptureBufferSipLen, s.CaptureBufferSipCapacity, s.CaptureBufferOutputLen, s.CaptureBufferOutputCapacity))
	}
	if s.BufferUsageAvailable == nil {
		lines = append(lines, "Approximate buffer usage: availability unknown")
	} else if !*s.BufferUsageAvailable {
		lines = append(lines, "Approximate buffer usage: unavailable")
	} else if s.BufferUsage > 100 {
		lines = append(lines, "Approximate buffer usage: unavailable (invalid reported percentage)")
	} else {
		lines = append(lines, fmt.Sprintf("Approximate buffer usage: %d%%", s.BufferUsage))
	}
	lines = append(lines, "Sender queue observations at batch creation (historical report, not current source queues):")
	lines = append(lines, packetqueuetelemetry.Lines(s.PacketQueues)...)
	return lines
}

func (n *NodesView) renderPacketBatchReports() string {
	var result strings.Builder
	for _, p := range n.processors {
		// The details belong to the selected receiver; never attach to a hunter.
		if p.Address != n.selectedProcessorAddr {
			continue
		}
		result.WriteByte('\n')
		for _, line := range packetBatchReportLines(p.PacketBatchReports) {
			result.WriteString(nodesview.TruncateString(line, n.width))
			result.WriteByte('\n')
		}
	}
	return result.String()
}

func (s *StatisticsView) renderReceiverPacketBatchReports() string {
	if s.distributedStats == nil {
		return ""
	}
	var result strings.Builder
	for _, p := range s.distributedStats.ProcessorSummaries {
		fmt.Fprintf(&result, "\nReceiver %s [%s]\n", sanitizeEventText(p.ProcessorID), sanitizeEventText(p.Address))
		for _, line := range packetBatchReportLines(p.PacketBatchReports) {
			result.WriteString("  " + line + "\n")
		}
	}
	return result.String()
}

// hasReceiverPacketBatchReports is a read-only presence check. A qualified empty
// set is useful receiver data even without local packets or registered hunters.
func (s *StatisticsView) hasReceiverPacketBatchReports() bool {
	if s.distributedDirty {
		for _, p := range s.pendingProcessors {
			if batchreport.ValidSet(p.PacketBatchReports) {
				return true
			}
		}
		return false
	}
	if s.distributedStats != nil {
		for _, p := range s.distributedStats.ProcessorSummaries {
			if batchreport.ValidSet(p.PacketBatchReports) {
				return true
			}
		}
	}
	return false
}
