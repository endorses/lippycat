//go:build tui || all

package components

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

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
