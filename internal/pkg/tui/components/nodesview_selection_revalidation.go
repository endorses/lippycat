//go:build tui || all

package components

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"strings"
)

func (n *NodesView) renderSelectionRevalidation() string {
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	count := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.SelectionRevalidationRejectedPacketProductsKnown {
		count = fmt.Sprint(h.SelectionRevalidationRejectedPacketProducts)
	}
	lines := []string{
		"Selection-revalidation rejected packet products: " + count,
		"Nonadditive subset of legacy post-capture dropped packet products.",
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
