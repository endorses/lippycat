//go:build tui || all

package components

import (
	"strings"

	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func (n *NodesView) renderHunterEventLossStatus() string {
	var hunters []HunterInfo
	if n.selectedProcessorAddr != "" {
		for _, processor := range n.processors {
			if processor.Address == n.selectedProcessorAddr {
				hunters = processor.Hunters
				break
			}
		}
	} else if hunter := n.GetSelectedHunter(); hunter != nil {
		hunters = []HunterInfo{*hunter}
	}
	if len(hunters) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n" + nodesview.TruncateString("Source event delivery and retention", n.width) + "\n")
	for _, hunter := range hunters {
		available := !hunter.StatsUnavailable && (hunter.SourceStatsReported == nil || *hunter.SourceStatsReported)
		for _, line := range strings.Split(renderSourceEventLossStatus(hunter.ID, hunter.EventLossStatus, available), "\n") {
			out.WriteString(nodesview.TruncateString(line, n.width))
			out.WriteByte('\n')
		}
	}
	return out.String()
}
