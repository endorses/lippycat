//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func tcpDiagnosticLines(value types.TCPDiagnostics, available bool) []string {
	if !available || !processorcount.ValidMetadata(value.Counters) {
		return []string{"TCP SIP counters: unavailable"}
	}
	m := value.Counters
	return []string{
		"TCP SIP counter epoch: " + sanitizeEventText(m.CounterEpoch),
		"Established idle retentions: " + diagnosticWorkCount(value.EstablishedIdleRetentions, m.CountersSaturated),
		"Pre-rearm discarded chunks: " + diagnosticWorkCount(value.PreRearmDiscardedChunks, m.CountersSaturated),
		"Rearm rejected chunks: " + diagnosticWorkCount(value.RearmRejectedChunks, m.CountersSaturated),
		"Rearm keepalive chunks: " + diagnosticWorkCount(value.RearmKeepaliveChunks, m.CountersSaturated),
		"Orphan controls: " + diagnosticWorkCount(value.OrphanControls, m.CountersSaturated),
		"Accept-rejected controls: " + diagnosticWorkCount(value.AcceptRejectedControls, m.CountersSaturated),
		"Replacement discarded bytes: " + diagnosticWorkCount(value.ReplacementDroppedBytes, m.CountersSaturated),
		"Independent TCP diagnostics; not source packet loss, rates or health.",
	}
}

func (n *NodesView) renderTCPDiagnostics() string {
	var hunters []HunterInfo
	if n.selectedProcessorAddr != "" {
		for _, p := range n.processors {
			if p.Address == n.selectedProcessorAddr {
				hunters = p.Hunters
				break
			}
		}
	} else if h := n.GetSelectedHunter(); h != nil {
		hunters = []HunterInfo{*h}
	}
	var out strings.Builder
	for _, h := range hunters {
		fmt.Fprintf(&out, "\n%s\n", nodesview.TruncateString("TCP SIP "+sanitizeEventText(h.ID), n.width))
		available := !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported)
		for _, line := range tcpDiagnosticLines(types.HunterTCPDiagnostics(h), available) {
			out.WriteString(nodesview.TruncateString(line, n.width))
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func (s *StatisticsView) renderHunterTCPDiagnostics() string {
	if s.distributedStats == nil {
		return ""
	}
	var out strings.Builder
	for _, h := range s.distributedStats.HunterContributions {
		fmt.Fprintf(&out, "\nTCP SIP %s [%s]\n", sanitizeEventText(h.ID), sanitizeEventText(h.ProcessorAddr))
		available := !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported)
		for _, line := range tcpDiagnosticLines(h.TCPDiagnostics, available) {
			out.WriteString("  " + line + "\n")
		}
	}
	return out.String()
}

func (s *StatisticsView) hasLocalTCPDiagnostics() bool {
	return s.bridgeStats != nil && s.bridgeStats.TCPDiagnostics.Counters != nil
}

func (s *StatisticsView) renderLocalTCPDiagnostics() string {
	if !s.hasLocalTCPDiagnostics() {
		return ""
	}
	return "\nLocal capture TCP SIP\n" + strings.Join(tcpDiagnosticLines(s.bridgeStats.TCPDiagnostics, true), "\n") + "\n"
}
