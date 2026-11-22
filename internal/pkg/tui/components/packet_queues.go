//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func sourcePacketQueueLines(value *data.PacketQueueTelemetry, unavailable bool, reported *bool) []string {
	if unavailable || (reported != nil && !*reported) {
		value = nil
	}
	return packetqueuetelemetry.Lines(value)
}

func (n *NodesView) renderPacketQueues() string {
	// Receiver history is rendered separately, never as a current source queue.
	if n.selectedProcessorAddr != "" {
		return ""
	}
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	var out strings.Builder
	out.WriteByte('\n')
	out.WriteString(nodesview.TruncateString("Source packet queues "+sanitizeEventText(h.ID), n.width))
	out.WriteByte('\n')
	for _, line := range sourcePacketQueueLines(h.PacketQueues, h.StatsUnavailable, h.SourceStatsReported) {
		out.WriteString(nodesview.TruncateString(line, n.width))
		out.WriteByte('\n')
	}
	return out.String()
}

func (s *StatisticsView) renderHunterPacketQueues() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\nSource packet queue observations\n")
	for _, h := range s.distributedStats.HunterContributions {
		fmt.Fprintf(&out, "\n  %s [%s]\n", sanitizeEventText(h.ID), sanitizeEventText(h.ProcessorAddr))
		for _, line := range sourcePacketQueueLines(h.PacketQueues, h.StatsUnavailable, h.SourceStatsReported) {
			fmt.Fprintf(&out, "    %s\n", line)
		}
	}
	return out.String()
}
