//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

// One selected hunter's source snapshot is distinct from receiver batch reports.
// It neither contributes a fleet total nor alters packet-loss or health metrics.
func (n *NodesView) renderSendErrorPacketProducts() string {
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	count := "unavailable"
	if !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported) && h.SendErrorPacketProductsKnown {
		count = fmt.Sprint(h.SendErrorPacketProducts)
	}
	lines := []string{
		"Send-error packet products: " + count,
		"Uncertain RPC outcomes; nonadditive, not unique packet loss.",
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
