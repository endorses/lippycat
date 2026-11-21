//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func (n *NodesView) renderObservedCaptureRefusals() string {
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	count := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.ObservedCaptureBoundaryRefusedAttemptsKnown {
		count = fmt.Sprint(h.ObservedCaptureBoundaryRefusedAttempts)
	}
	lines := []string{
		"Observed-capture boundary refused attempts: " + count,
		"Refused pre-callback lifetime/policy checks; repeated probes count separately.",
		"Nonadditive legacy aggregate subset; not packet products or unique packet loss.",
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
