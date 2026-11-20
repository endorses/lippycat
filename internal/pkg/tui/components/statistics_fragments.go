//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func (s *StatisticsView) renderHunterFragmentDiagnostics() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	result.WriteString("\nHunter fragment reconstruction\n")
	result.WriteString("One current capture snapshot per hunter; families and epochs are not summed. Rejected attempts are not raw packet drops.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		fmt.Fprintf(&result, "\n  %s [%s]\n", sanitizeEventText(hunter.ID), sanitizeEventText(hunter.ProcessorAddr))
		available := !hunter.StatsUnavailable && (hunter.SourceStatsReported == nil || *hunter.SourceStatsReported)
		for _, line := range nodesview.FragmentDiagnosticLines(hunter.Fragments, available) {
			fmt.Fprintf(&result, "    %s\n", line)
		}
	}
	return result.String()
}
