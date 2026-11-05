//go:build tui || all

package components

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/api/gen/management"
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
