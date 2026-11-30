//go:build tui || all

package components

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Report health as received; transport selection is additional context and
// neither pressure counters nor connection state can clear a reported fault.
func (s *StatisticsView) renderHunterHealth() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(s.theme.InfoColor)
	result.WriteString(title.Render("Hunter health"))
	result.WriteString("\nConnection details do not prove source activation or current authority.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		result.WriteString("\n  " + sanitizeEventText(hunter.ID))
		if hunter.ProcessorAddr != "" {
			result.WriteString(" [" + sanitizeEventText(hunter.ProcessorAddr) + "]")
		}
		result.WriteString("\n    Reported health: " + sanitizeEventText(hunter.Status) + "\n")
		if hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported {
			result.WriteString("    Awaiting source statistics\n")
		}
		selection := hunter.ProcessorSelection
		if selection == nil || hunter.StatsUnavailable {
			result.WriteString("    Processor selection: unavailable\n")
			continue
		}
		state := sanitizeEventText(selection.State)
		if state == "" {
			state = "unknown (reported)"
		}
		result.WriteString("    Processor selection: " + state + "\n")
		count := strconv.FormatUint(selection.FailoverCount, 10)
		switch {
		case selection.FailoverCountSaturated == nil:
			count += " (overflow unknown)"
		case selection.GetFailoverCountSaturated():
			count = "at least " + count
		}
		result.WriteString("    Processor failovers: " + count + "\n")
		for _, field := range []struct{ label, value string }{
			{"Reason", selection.Reason}, {"Active endpoint", selection.ActiveEndpoint}, {"Attempt endpoint", selection.AttemptEndpoint},
		} {
			if field.value != "" {
				result.WriteString("    " + field.label + ": " + sanitizeEventText(field.value) + "\n")
			}
		}
	}
	return result.String()
}
