//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func sipRetryLines(value *management.SIPRetryTelemetry) []string {
	if value == nil || !processorcount.ValidMetadata(value.Counters) {
		return []string{"SIP retry counters: unavailable"}
	}
	m := value.Counters
	return []string{
		"SIP retry counter epoch: " + sanitizeEventText(m.CounterEpoch),
		"Retry observations: " + diagnosticWorkCount(value.RetriesSeen, m.CountersSaturated),
		"Recovered calls: " + diagnosticWorkCount(value.RecoveredCalls, m.CountersSaturated),
		"Retry window expiries: " + diagnosticWorkCount(value.WindowExpiries, m.CountersSaturated),
		"Rejected retry attempts: " + diagnosticWorkCount(value.RejectedAttempts, m.CountersSaturated),
		"Rejected retry media: " + diagnosticWorkCount(value.RejectedMedia, m.CountersSaturated),
	}
}

func pcapWriterLines(value *management.PcapWriterTelemetry) []string {
	if value == nil {
		return []string{"PCAP writer gauges: unavailable", "PCAP writer counters: unavailable", "PCAP lifecycle counters: unavailable"}
	}
	lines := []string{fmt.Sprintf("Active PCAP writers: %d; retained tombstones: %d", value.ActiveWriters, value.Tombstones)}
	if m := value.WriterCounters; processorcount.ValidMetadata(m) {
		lines = append(lines,
			"PCAP writer counter epoch: "+sanitizeEventText(m.CounterEpoch),
			"Protocol finalizations: "+diagnosticWorkCount(value.ProtocolFinalizations, m.CountersSaturated),
			"Idle finalizations: "+diagnosticWorkCount(value.IdleFinalizations, m.CountersSaturated),
			"Capacity finalizations: "+diagnosticWorkCount(value.CapacityFinalizations, m.CountersSaturated),
			"Manual finalizations: "+diagnosticWorkCount(value.ManualFinalizations, m.CountersSaturated),
			"Suppressed late packet products: "+diagnosticWorkCount(value.SuppressedLatePackets, m.CountersSaturated),
			"Filename collisions: "+diagnosticWorkCount(value.FilenameCollisions, m.CountersSaturated),
			"Callback failures: "+diagnosticWorkCount(value.CallbackFailures, m.CountersSaturated))
	} else {
		lines = append(lines, "PCAP writer counters: unavailable")
	}
	if m := value.LifecycleCounters; processorcount.ValidMetadata(m) {
		lines = append(lines, "PCAP lifecycle counter epoch: "+sanitizeEventText(m.CounterEpoch),
			"Tombstone capacity evictions: "+diagnosticWorkCount(value.TombstoneCapacityEvictions, m.CountersSaturated))
	} else {
		lines = append(lines, "PCAP lifecycle counters: unavailable")
	}
	return lines
}

func protocolDiagnosticLines(value types.ProtocolDiagnostics) []string {
	lines := sipRetryLines(value.SIPRetry)
	lines = append(lines, pcapWriterLines(value.PCAPWriter)...)
	return append(lines, "Independent receiver diagnostics; do not add to source loss or infer rates/health.")
}

func (n *NodesView) renderProtocolDiagnostics() string {
	if n.selectedProcessorAddr == "" {
		return ""
	}
	var out strings.Builder
	for _, p := range n.processors {
		if p.Address == n.selectedProcessorAddr {
			out.WriteByte('\n')
			for _, line := range protocolDiagnosticLines(p.ProtocolDiagnostics) {
				out.WriteString(nodesview.TruncateString(line, n.width))
				out.WriteByte('\n')
			}
			break
		}
	}
	return out.String()
}

func (s *StatisticsView) renderProtocolDiagnostics() string {
	if s.distributedStats == nil {
		return ""
	}
	var out strings.Builder
	for _, p := range s.distributedStats.ProcessorSummaries {
		if p.ProtocolDiagnostics.SIPRetry == nil && p.ProtocolDiagnostics.PCAPWriter == nil {
			continue
		}
		fmt.Fprintf(&out, "\nReceiver protocol diagnostics %s [%s]\n", sanitizeEventText(p.ProcessorID), sanitizeEventText(p.Address))
		for _, line := range protocolDiagnosticLines(p.ProtocolDiagnostics) {
			out.WriteString("  " + line + "\n")
		}
	}
	return out.String()
}

func (s *StatisticsView) hasProtocolDiagnostics() bool {
	if s.distributedDirty {
		for _, p := range s.pendingProcessors {
			if p.ProtocolDiagnostics.SIPRetry != nil || p.ProtocolDiagnostics.PCAPWriter != nil {
				return true
			}
		}
		return false
	}
	if s.distributedStats != nil {
		for _, p := range s.distributedStats.ProcessorSummaries {
			if p.ProtocolDiagnostics.SIPRetry != nil || p.ProtocolDiagnostics.PCAPWriter != nil {
				return true
			}
		}
	}
	return false
}
