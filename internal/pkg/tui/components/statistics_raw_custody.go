//go:build tui || all

package components

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func (s *StatisticsView) renderHunterRawCustody() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(s.theme.InfoColor)
	result.WriteString(title.Render("Reliable packet custody"))
	result.WriteString("\nSequence frontiers and retained records are per producer, not packet rates.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		result.WriteString("\n  " + sanitizeEventText(hunter.ID))
		if hunter.ProcessorAddr != "" {
			result.WriteString(" [" + sanitizeEventText(hunter.ProcessorAddr) + "]")
		}
		result.WriteString("\n")
		raw := hunter.RawPackets
		if raw == nil || hunter.StatsUnavailable || hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported {
			result.WriteString("    Retained custody: unavailable\n")
			continue
		}
		if raw.SpoolStateReported != nil && !*raw.SpoolStateReported {
			result.WriteString("    Retained custody: no spool owner reported\n")
			continue
		}
		for _, field := range []struct{ name, value string }{
			{"Producer session", raw.ProducerSessionId}, {"Destination", raw.DestinationId}, {"Receipt scope", raw.AckScope},
		} {
			value := sanitizeEventText(field.value)
			if value == "" {
				value = "unknown"
			}
			result.WriteString("    " + field.name + ": " + value + "\n")
		}
		if raw.SpoolStateReported == nil {
			result.WriteString("    Spool state: unknown (legacy snapshot)\n")
		} else {
			state := "reported"
			switch {
			case raw.DurabilityUncertain:
				state = "durability uncertain (last known gauges)"
			case raw.Closed:
				state = "closed (last known gauges)"
			case raw.CleanupFault:
				state = "cleanup fault (last known gauges)"
			}
			result.WriteString("    Spool state: " + state + "\n")
			result.WriteString(fmt.Sprintf("    Durability uncertain: %t; cleanup fault: %t; closed: %t\n", raw.DurabilityUncertain, raw.CleanupFault, raw.Closed))
			result.WriteString("    Local sequence frontier: " + strconv.FormatUint(raw.LastSequence, 10) + "\n")
			result.WriteString("    Pending loss ranges: " + strconv.FormatUint(raw.PendingLossRanges, 10) + "\n")
		}
		// These compatibility fields existed before explicit spool availability.
		result.WriteString("    Acknowledged sequence: " + strconv.FormatUint(raw.AckedSequence, 10) + "\n")
		result.WriteString(fmt.Sprintf("    Retained records: %d; retained bytes: %d\n", raw.QueuedRecords, raw.QueuedBytes))
		result.WriteString("    Oldest retained age: " + rawCustodyAge(raw) + "\n")
		for _, line := range rawSpoolLossLines(raw) {
			result.WriteString("    " + line + "\n")
		}
		result.WriteString(renderRawDeliveryCounters(raw.Delivery))
	}
	return result.String()
}

func renderRawDeliveryCounters(delivery *management.RawPacketDeliveryCounters) string {
	if delivery == nil {
		return "    Delivery counters: unavailable\n"
	}
	if delivery.Epoch == "" {
		return "    Delivery counters: unavailable (missing epoch)\n"
	}
	var result strings.Builder
	result.WriteString("    Delivery counter epoch: " + sanitizeEventText(delivery.Epoch) + "\n")
	result.WriteString("    Cumulative in this process epoch; restored history is not reconstructed.\n")
	result.WriteString(fmt.Sprintf("    Batch send attempts: %d; packet-product send attempts: %d\n", delivery.BatchSendAttempts, delivery.PacketProductSendAttempts))
	result.WriteString(fmt.Sprintf("    Repeat batch attempts: %d; repeat packet-product attempts: %d\n", delivery.RepeatBatchSendAttempts, delivery.RepeatPacketProductSendAttempts))
	result.WriteString(fmt.Sprintf("    Unclassified batch attempts: %d; unclassified packet-product attempts: %d\n", delivery.UnclassifiedBatchSendAttempts, delivery.UnclassifiedPacketProductSendAttempts))
	result.WriteString(fmt.Sprintf("    Acknowledged batches: %d; acknowledged packet products: %d\n", delivery.AcknowledgedBatches, delivery.AcknowledgedPacketProducts))
	result.WriteString(fmt.Sprintf("    Exact duplicate receipts: batches %d; losses %d\n", delivery.ExactDuplicateBatchReceipts, delivery.ExactDuplicateLossReceipts))
	result.WriteString(fmt.Sprintf("    Loss-only send attempts: %d; acknowledged loss receipts: %d\n", delivery.LossSendAttempts, delivery.AcknowledgedLossReceipts))
	if delivery.Saturated {
		result.WriteString("    Counter overflow observed; saturated counts are lower bounds.\n")
	}
	return result.String()
}

func rawCustodyAge(raw *management.RawPacketStatus) string {
	if raw.SpoolStateReported == nil {
		return "unknown (legacy snapshot)"
	}
	if !*raw.SpoolStateReported {
		return "unavailable"
	}
	switch raw.OldestAgeState {
	case "known":
		if raw.OldestAgeNs < 0 || raw.QueuedRecords == 0 {
			return "unavailable (inconsistent snapshot)"
		}
		return time.Duration(raw.OldestAgeNs).String()
	case "empty":
		if raw.QueuedRecords != 0 {
			return "unavailable (inconsistent snapshot)"
		}
		return "empty queue"
	case "restored_unknown":
		return "unknown (restored records)"
	case "unavailable":
		return "unavailable"
	default:
		return "unknown (unsupported state)"
	}
}

func rawSpoolLossLines(raw *management.RawPacketStatus) []string {
	losses := types.ReportedRawSpoolLosses(raw)
	if losses == nil {
		return []string{"Sender spool loss counters: unavailable"}
	}
	return []string{
		"Sender spool loss counter epoch: " + sanitizeEventText(losses.CounterEpoch),
		"Spool records discarded with unknown packet count: " + strconv.FormatUint(losses.UnmeasuredRecords, 10),
		"Oversized packet products: " + diagnosticWorkCount(losses.OversizedPacketProducts, losses.OversizedSaturated),
		"Capacity-exhausted packet products: " + diagnosticWorkCount(losses.ExhaustedPacketProducts, losses.ExhaustedSaturated),
		"Expired packet products: " + diagnosticWorkCount(losses.ExpiredPacketProducts, losses.ExpiredSaturated),
		"Purged packet products: " + diagnosticWorkCount(losses.PurgedPacketProducts, losses.PurgedSaturated),
	}
}

func (n *NodesView) renderRawSpoolLosses() string {
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil || h.RawPackets == nil || h.StatsUnavailable || h.SourceStatsReported != nil && !*h.SourceStatsReported {
		return ""
	}
	var result strings.Builder
	result.WriteByte('\n')
	for _, line := range rawSpoolLossLines(h.RawPackets) {
		result.WriteString(nodesview.TruncateString(line, n.width))
		result.WriteByte('\n')
	}
	return result.String()
}
