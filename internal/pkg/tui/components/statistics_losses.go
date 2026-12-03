//go:build tui || all

package components

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

func stageProductCount(count uint64, known bool) string {
	if !known {
		return "unavailable"
	}
	return strconv.FormatUint(count, 10)
}

func (s *StatisticsView) renderHunterStageLosses() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(s.theme.InfoColor)
	result.WriteString(title.Render("Hunter stage losses"))
	result.WriteString("\nStage-reported counts can overlap and use different units.\n")
	result.WriteString("These counts are not additive packet loss.\n")
	result.WriteString("Analysis counts reported analysis opportunities/refusals.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		identity := sanitizeEventText(hunter.ID)
		if hunter.ProcessorAddr != "" {
			identity = fmt.Sprintf("%s [%s]", identity, sanitizeEventText(hunter.ProcessorAddr))
		}
		result.WriteString("\n  " + identity + "\n")
		if hunter.StatsUnavailable {
			result.WriteString("    Stage counters: unavailable\n")
			continue
		}
		if hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported {
			result.WriteString("    Stage counters: unavailable (source not reported)\n")
			continue
		}
		if hunter.SourceStatsReported == nil {
			result.WriteString("    Source availability: unknown (received snapshot)\n")
		}
		if hunter.CounterEpoch == "" {
			result.WriteString("    Counter lifetime: unknown\n")
		} else {
			result.WriteString("    Counter lifetime: " + sanitizeEventText(hunter.CounterEpoch) + "\n")
		}
		if hunter.CountersSaturated == nil {
			result.WriteString("    Counter saturation: unknown\n")
		} else if *hunter.CountersSaturated {
			result.WriteString("    WARNING: Cumulative source counters saturated; values are lower bounds.\n")
		} else {
			result.WriteString("    Counter saturation: none reported\n")
		}
		handedOff := "unavailable"
		if hunter.BestEffortHandedOffPacketProductsKnown {
			handedOff = strconv.FormatUint(hunter.BestEffortHandedOffPacketProducts, 10)
		}
		selected := "unavailable"
		if hunter.SelectedPacketProductsKnown {
			selected = strconv.FormatUint(hunter.SelectedPacketProducts, 10)
		}
		result.WriteString("    Selected packet products: " + selected + "\n")
		result.WriteString("    Best-effort handed-off packet products: " + handedOff + "\n")
		result.WriteString("    Successful local Send; nonadditive legacy forwarded subset, not receipt/custody.\n")
		destinationRefusals := "unavailable"
		if hunter.RawDestinationRefusedPacketProductsKnown {
			destinationRefusals = strconv.FormatUint(hunter.RawDestinationRefusedPacketProducts, 10)
		}
		result.WriteString("    Raw destination refused packet products: " + destinationRefusals + "\n")
		result.WriteString("    Reliable raw destination policy refusals before raw identity assignment.\n")
		selectionRejected := "unavailable"
		if hunter.SelectionRevalidationRejectedPacketProductsKnown {
			selectionRejected = strconv.FormatUint(hunter.SelectionRevalidationRejectedPacketProducts, 10)
		}
		result.WriteString("    Selection-revalidation rejected packet products: " + selectionRejected + "\n")
		result.WriteString("    Nonadditive subset of legacy post-capture dropped packet products.\n")
		sendErrors := "unavailable"
		if hunter.SendErrorPacketProductsKnown {
			sendErrors = strconv.FormatUint(hunter.SendErrorPacketProducts, 10)
		}
		result.WriteString("    Send-error packet products: " + sendErrors + "\n")
		result.WriteString("    Uncertain RPC outcomes; nonadditive, not unique packet loss.\n")
		boundaryRefusals := "unavailable"
		if hunter.ObservedCaptureBoundaryRefusedAttemptsKnown {
			boundaryRefusals = strconv.FormatUint(hunter.ObservedCaptureBoundaryRefusedAttempts, 10)
		}
		result.WriteString("    Observed-capture boundary refused attempts: " + boundaryRefusals + "\n")
		result.WriteString("    Refused pre-callback lifetime/policy checks; repeated probes count separately.\n")
		result.WriteString("    Nonadditive legacy aggregate subset; not packet products or unique packet loss.\n")
		result.WriteString("    Prequeue boundary refused packet products: " + stageProductCount(hunter.PrequeueBoundaryRefusedPacketProducts, hunter.PrequeueBoundaryRefusedPacketProductsKnown) + "\n")
		queuedBoundaryRefusals := "unavailable"
		if hunter.QueuedBoundaryRefusedPacketProductsKnown {
			queuedBoundaryRefusals = strconv.FormatUint(hunter.QueuedBoundaryRefusedPacketProducts, 10)
		}
		result.WriteString("    Queued-boundary refused packet products: " + queuedBoundaryRefusals + "\n")
		result.WriteString("    Queued validation refusals outside ordinary selection revalidation.\n")
		result.WriteString("    Nonadditive legacy dropped subset; not unique packet loss or custody.\n")
		queueRefusals := "unavailable"
		if hunter.BatchQueueRefusedPacketProductsKnown {
			queueRefusals = strconv.FormatUint(hunter.BatchQueueRefusedPacketProducts, 10)
		}
		result.WriteString("    Batch queue refusals (packet products): " + queueRefusals + "\n")
		captureRetired := "unavailable"
		if hunter.CaptureQueueRetiredPacketProductsKnown {
			captureRetired = strconv.FormatUint(hunter.CaptureQueueRetiredPacketProducts, 10)
		}
		result.WriteString("    Capture queue retirement (packet products): " + captureRetired + "\n")
		retirement := "unavailable"
		if hunter.RetirementDiscardsKnown {
			retirement = strconv.FormatUint(hunter.RetirementDiscards, 10)
		}
		result.WriteString("    Retirement discards (packet envelopes): " + retirement + "\n")
		result.WriteString("    Shutdown discarded packet products: " + stageProductCount(hunter.ShutdownDiscardedPacketProducts, hunter.ShutdownDiscardedPacketProductsKnown) + "\n")
		result.WriteString("    Manager-retirement discarded packet products: " + stageProductCount(hunter.ManagerRetirementDiscardedPacketProducts, hunter.ManagerRetirementDiscardedPacketProductsKnown) + "\n")
		result.WriteString("    Peer representation refused packet products: " + stageProductCount(hunter.ForwardingRepresentationRefusedPacketProducts, hunter.ForwardingRepresentationRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Best-effort discards without a stream (packet products): " + stageProductCount(hunter.BestEffortNoStreamPacketProducts, hunter.BestEffortNoStreamPacketProductsKnown) + "\n")
		result.WriteString("    Best-effort encoding or validation discards (packet products): " + stageProductCount(hunter.BestEffortEncodingErrorPacketProducts, hunter.BestEffortEncodingErrorPacketProductsKnown) + "\n")
		result.WriteString("    Legacy drops include both pre-send counts.\n")
		result.WriteString("    Best-effort disk write failures (packet products): " + stageProductCount(hunter.BestEffortDiskWriteFailedPacketProducts, hunter.BestEffortDiskWriteFailedPacketProductsKnown) + "\n")
		result.WriteString("    Best-effort disk capacity refusals (packet products): " + stageProductCount(hunter.BestEffortDiskCapacityRefusedPacketProducts, hunter.BestEffortDiskCapacityRefusedPacketProductsKnown) + "\n")
		result.WriteString("    DNS packet analysis lost originals (records): " + stageProductCount(hunter.DnsAnalysisLostOriginalRecords, hunter.DnsAnalysisLostOriginalRecordsKnown) + "\n")
		result.WriteString("    HTTP/email/TLS packet analysis lost originals (records): " + stageProductCount(hunter.PacketAnalysisLostOriginalRecords, hunter.PacketAnalysisLostOriginalRecordsKnown) + "\n")
		result.WriteString("    Best-effort disk replay discarded packet products: " + stageProductCount(hunter.BestEffortDiskReplayDiscardedPacketProducts, hunter.BestEffortDiskReplayDiscardedPacketProductsKnown) + "\n")
		result.WriteString("    Forwarding payload capacity refusals (packet products): " + stageProductCount(hunter.ForwardingPayloadRefusedPacketProducts, hunter.ForwardingPayloadRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Forwarding metadata capacity refusals (packet products): " + stageProductCount(hunter.ForwardingMetadataRefusedPacketProducts, hunter.ForwardingMetadataRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Native analysis lost original records: " + stageProductCount(hunter.NativeAnalysisLostOriginalRecords, hunter.NativeAnalysisLostOriginalRecordsKnown) + "\n")
		result.WriteString("    Forwarding metadata encoding errors (packet products): " + stageProductCount(hunter.ForwardingMetadataEncodingErrorPacketProducts, hunter.ForwardingMetadataEncodingErrorPacketProductsKnown) + "\n")
		result.WriteString("    Native original conversion failures (attempts): " + stageProductCount(hunter.NativeOriginalConversionFailedAttempts, hunter.NativeOriginalConversionFailedAttemptsKnown) + "\n")
		result.WriteString("    Native SIP metadata retention refusals (packet products): " + stageProductCount(hunter.NativeSIPMetadataRetentionRefusedPacketProducts, hunter.NativeSIPMetadataRetentionRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Application-filter exclusions (input products): " + stageProductCount(hunter.ApplicationFilterRejectedPacketProducts, hunter.ApplicationFilterRejectedPacketProductsKnown) + "\n")
		result.WriteString("    Dequeued packet products refused by destination policy: " + stageProductCount(hunter.CaptureQueueDestinationRefusedPacketProducts, hunter.CaptureQueueDestinationRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Dequeued packet products refused by shutdown: " + stageProductCount(hunter.CaptureQueueShutdownRefusedPacketProducts, hunter.CaptureQueueShutdownRefusedPacketProductsKnown) + "\n")
		result.WriteString("    Best-effort disk replay discarded records with unknown packet counts: " + stageProductCount(hunter.BestEffortDiskReplayDiscardedUnknownRecords, hunter.BestEffortDiskReplayDiscardedUnknownRecordsKnown) + "\n")
		result.WriteString("    Best-effort disk shutdown discarded records with unknown packet counts: " + stageProductCount(hunter.BestEffortDiskShutdownDiscardedUnknownRecords, hunter.BestEffortDiskShutdownDiscardedUnknownRecordsKnown) + "\n")
		result.WriteString("    Best-effort disk route retirement discarded records with unknown packet counts: " + stageProductCount(hunter.BestEffortDiskRetirementDiscardedUnknownRecords, hunter.BestEffortDiskRetirementDiscardedUnknownRecordsKnown) + "\n")
		for _, field := range []struct {
			name  string
			value uint64
		}{
			{"Capture", hunter.CaptureLosses},
			{"Analysis", hunter.AnalysisLosses},
			{"Queue", hunter.QueueLosses},
			{"Unsupported kind", hunter.UnsupportedKindLosses},
			{"Transport", hunter.TransportLosses},
		} {
			result.WriteString("    " + field.name + ": " + strconv.FormatUint(field.value, 10) + "\n")
		}
	}
	return result.String()
}

// retirementDiscardSummary uses one cumulative observation per source. Repeated
// reports from different processors are comparable only within one known epoch.
func (s *StatisticsView) retirementDiscardSummary() string {
	if s.distributedStats == nil {
		return "N/A"
	}
	type retirementSample struct {
		epoch                       string
		count                       uint64
		known, ambiguous, saturated bool
	}
	sources := make(map[string]retirementSample)
	for _, hunter := range s.distributedStats.HunterContributions {
		sample, seen := sources[hunter.ID]
		if !seen {
			sources[hunter.ID] = sample
		}
		if hunter.StatsUnavailable || !hunter.RetirementDiscardsKnown || hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported {
			continue
		}
		if sample.known && (sample.epoch == "" || sample.epoch != hunter.CounterEpoch) {
			sample.ambiguous = true
		}
		sample.epoch = hunter.CounterEpoch
		sample.known = true
		sample.count = max(sample.count, hunter.RetirementDiscards)
		sample.saturated = sample.saturated || hunter.CountersSaturated != nil && *hunter.CountersSaturated
		sources[hunter.ID] = sample
	}

	var sum uint64
	var reported int
	var saturated bool
	for _, sample := range sources {
		if !sample.known || sample.ambiguous {
			continue
		}
		var ok bool
		sum, ok = checkedDiagnosticSum(sum, sample.count)
		if !ok {
			return "N/A (sum exceeds uint64)"
		}
		reported++
		saturated = saturated || sample.saturated
	}
	if reported == 0 {
		return "N/A"
	}
	count := strconv.FormatUint(sum, 10)
	if saturated {
		count += " (lower bound)"
	}
	if total := len(sources); reported != total {
		return fmt.Sprintf("%s (partial; %d/%d sources reported)", count, reported, total)
	}
	return count
}
