//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
)

func forwardingCounterLines(value *management.ForwardingCounters) []string {
	if !processorcount.ValidForwarding(value) {
		return []string{"Forwarding counters: unavailable"}
	}
	return []string{
		"Forwarding counter epoch: " + sanitizeEventText(value.CounterEpoch),
		"Dropped batch attempts: " + diagnosticWorkCount(value.DroppedBatchAttempts, value.DroppedBatchAttemptsSaturated),
		"Dropped packet products: " + diagnosticWorkCount(value.DroppedPacketProducts, value.DroppedPacketProductsSaturated),
		"Capture event-loss boundary observations: " + diagnosticWorkCount(value.CaptureEventLossObservations, value.CaptureEventLossSaturated),
		"Analysis event-loss boundary observations: " + diagnosticWorkCount(value.AnalysisEventLossObservations, value.AnalysisEventLossSaturated),
		"Queue event-loss boundary observations: " + diagnosticWorkCount(value.QueueEventLossObservations, value.QueueEventLossSaturated),
		"Unsupported event-loss boundary observations: " + diagnosticWorkCount(value.UnsupportedEventLossObservations, value.UnsupportedEventLossSaturated),
		"Transport event-loss boundary observations: " + diagnosticWorkCount(value.TransportEventLossObservations, value.TransportEventLossSaturated),
		"Counts are not unique losses; do not sum or infer rates/health.",
	}
}

func (n *NodesView) renderForwardingCounters() string {
	if n.selectedProcessorAddr == "" {
		return ""
	}
	var out strings.Builder
	for _, p := range n.processors {
		if p.Address == n.selectedProcessorAddr {
			out.WriteByte('\n')
			for _, line := range forwardingCounterLines(p.ForwardingCounters) {
				out.WriteString(nodesview.TruncateString(line, n.width))
				out.WriteByte('\n')
			}
			break
		}
	}
	return out.String()
}

func (s *StatisticsView) renderForwardingCounters() string {
	if s.distributedStats == nil {
		return ""
	}
	var out strings.Builder
	for _, p := range s.distributedStats.ProcessorSummaries {
		fmt.Fprintf(&out, "\nReceiver forwarding %s [%s]\n", sanitizeEventText(p.ProcessorID), sanitizeEventText(p.Address))
		for _, line := range forwardingCounterLines(p.ForwardingCounters) {
			out.WriteString("  " + line + "\n")
		}
	}
	return out.String()
}

func (s *StatisticsView) hasForwardingCounters() bool {
	if s.distributedDirty {
		for _, p := range s.pendingProcessors {
			if processorcount.ValidForwarding(p.ForwardingCounters) {
				return true
			}
		}
		return false
	}
	if s.distributedStats != nil {
		for _, p := range s.distributedStats.ProcessorSummaries {
			if processorcount.ValidForwarding(p.ForwardingCounters) {
				return true
			}
		}
	}
	return false
}
