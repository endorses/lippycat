//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/api/gen/management"
)

func (s *StatisticsView) renderHunterEventLossStatus() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	result.WriteString(lipgloss.NewStyle().Bold(true).Foreground(s.theme.InfoColor).Render("Source event delivery, retention and loss observations"))
	result.WriteString("\nPopulations can overlap; never sum them as unique lost events.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		available := !hunter.StatsUnavailable && (hunter.SourceStatsReported == nil || *hunter.SourceStatsReported)
		result.WriteString(renderSourceEventLossStatus(hunter.ID, hunter.EventLossStatus, available))
	}
	return result.String()
}

// Only the fixed catalog is rendered. Duplicate or future kinds cannot enlarge
// output or turn ambiguous observations into an invented aggregate.
func renderEventLossKinds(label string, values []*management.EventLossKindStatus) string {
	var rows [10]*management.EventLossKindStatus
	unsupported, duplicate := false, false
	for _, value := range values {
		if value == nil || value.Kind < 1 || value.Kind > 9 {
			unsupported = true
			continue
		}
		index := int(value.Kind)
		if rows[index] != nil {
			duplicate = true
			continue
		}
		rows[index] = value
	}
	if duplicate {
		return "    " + label + ": unavailable (duplicate kind)\n"
	}
	var result strings.Builder
	result.WriteString("    " + label + ":\n")
	labels := [...]string{"", "capture", "analysis", "dispatch", "buffer", "transport", "subscriber", "unsupported event", "policy omission", "reconnect"}
	observed := false
	for index := 1; index < len(rows); index++ {
		row := rows[index]
		if row == nil {
			continue
		}
		observed = true
		result.WriteString(fmt.Sprintf("      %s: count-only %d; exact events %d; range units %d", labels[index], row.CountOnly, row.ExactEvents, row.RangeUnits))
		if row.Saturated {
			result.WriteString(" (lower bounds)")
		}
		result.WriteString("\n")
	}
	if unsupported {
		result.WriteString("      Unsupported kind observations: unavailable\n")
	} else if !observed {
		result.WriteString("      none observed\n")
	}
	return result.String()
}

// Shared by source-scoped Statistics and Nodes; rendering never mutates snapshots.
func renderSourceEventLossStatus(id string, status *management.EventLossStatus, available bool) string {
	var result strings.Builder
	result.WriteString("\n  " + sanitizeEventText(id) + "\n")
	if !available || status == nil {
		result.WriteString("    Event-loss status: unavailable\n")
		return result.String()
	}
	if status.Version != 1 {
		result.WriteString("    Event-loss status: unavailable (unsupported version)\n")
		return result.String()
	}
	if status.CollectorEpoch == "" {
		result.WriteString("    Event-loss status: unavailable (missing collector epoch)\n")
		return result.String()
	}
	result.WriteString("    Source node: " + sanitizeEventText(status.SourceNodeId) + "\n")
	result.WriteString("    Collector epoch: " + sanitizeEventText(status.CollectorEpoch) + "\n")
	if dispatch := status.Dispatcher; dispatch == nil {
		result.WriteString("    Dispatcher refusals: no dispatcher owner\n")
	} else if dispatch.CounterEpoch == "" {
		result.WriteString("    Dispatcher refusals: unavailable (missing epoch)\n")
	} else {
		result.WriteString("    Dispatcher counter epoch: " + sanitizeEventText(dispatch.CounterEpoch) + "\n")
		result.WriteString(fmt.Sprintf("    Retryable/fanout refusal observations: unassigned %d; assigned %d (not final losses)\n", dispatch.UnassignedRefusals, dispatch.AssignedRefusals))
		if dispatch.CountersSaturated {
			result.WriteString("    Dispatcher counts are lower bounds.\n")
		}
	}
	producer := status.Producer
	if producer == nil {
		result.WriteString("    Event producer: no event producer owner\n")
		return result.String()
	}
	result.WriteString("    Producer source: " + sanitizeEventText(producer.SourceNodeId) + "\n")
	result.WriteString("    Producer session: " + sanitizeEventText(producer.ProducerSessionId) + "\n")
	result.WriteString(fmt.Sprintf("    Sink attached: %t; terminal: %t; batch sequence exhausted: %t\n", producer.SinkAttached, producer.Terminal, producer.BatchSequenceExhausted))
	result.WriteString(fmt.Sprintf("    Volatile local loss groups: %d; count-only overflow: %t\n", producer.LocalLossGroups, producer.CountOnlyOverflow))
	result.WriteString(renderEventLossKinds("Volatile local pending", producer.LocalPending))
	if producer.Saturated {
		result.WriteString("    Volatile producer loss-observation counts are lower bounds.\n")
	}
	result.WriteString(renderEventDeliveryCounters(producer.Delivery))
	spool := producer.Spool
	if spool == nil || !spool.Available {
		result.WriteString("    Spool loss observations: unavailable\n")
		return result.String()
	}
	result.WriteString(fmt.Sprintf("    Spool: durable %t; closed %t; durability uncertain %t; checkpoint required %t; cleanup failed %t\n", spool.Durable, spool.Closed, spool.DurabilityUncertain, spool.CheckpointRequired, spool.CleanupFailed))
	if spool.Closed || spool.DurabilityUncertain {
		result.WriteString("    Spool observations are last held metadata.\n")
	}
	result.WriteString(fmt.Sprintf("    Spool identity set: %t; homogeneous: %t\n", spool.IdentitySet, spool.Homogeneous))
	if spool.IdentitySet {
		result.WriteString("    Spool source: " + sanitizeEventText(spool.SourceNodeId) + "; session: " + sanitizeEventText(spool.ProducerSessionId) + "\n")
	}
	result.WriteString(renderEventRetention(spool))
	result.WriteString(renderEventLossKinds("Spool pending", spool.Pending))
	result.WriteString(renderEventLossKinds("Retained carrier observations (may overlap)", spool.Retained))
	result.WriteString(fmt.Sprintf("    Pending metadata: %d/%d units; %d/%d bytes; capacity full: %t\n", spool.PendingMetadataUnits, spool.PendingMetadataUnitLimit, spool.PendingMetadataBytes, spool.PendingMetadataByteLimit, spool.PendingMetadataCapacityFull))
	if spool.Saturated {
		result.WriteString("    Spool loss-observation counts are lower bounds.\n")
	}
	return result.String()
}
