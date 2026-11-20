//go:build tui || all

package components

import (
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func protocolDiagnosticFixture() types.ProtocolDiagnostics {
	return types.ProtocolDiagnostics{
		SIPRetry: &management.SIPRetryTelemetry{Counters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "retry\nunsafe"}},
		PCAPWriter: &management.PcapWriterTelemetry{
			WriterCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer"},
			LifecycleCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "lifecycle"},
		},
	}
}

func TestProtocolDiagnosticPresentationQualificationMaximumAndIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "empty", "version zero", "future", "zero", "maximum", "retry saturated", "writer saturated", "lifecycle saturated"} {
		t.Run(state, func(t *testing.T) {
			value := protocolDiagnosticFixture()
			switch state {
			case "absent":
				value = types.ProtocolDiagnostics{}
			case "empty":
				value.SIPRetry.Counters.CounterEpoch, value.PCAPWriter.WriterCounters.CounterEpoch, value.PCAPWriter.LifecycleCounters.CounterEpoch = "", "", ""
			case "version zero":
				value.SIPRetry.Counters.Version, value.PCAPWriter.WriterCounters.Version, value.PCAPWriter.LifecycleCounters.Version = 0, 0, 0
			case "future":
				value.SIPRetry.Counters.Version, value.PCAPWriter.WriterCounters.Version, value.PCAPWriter.LifecycleCounters.Version = 99, 99, 99
			}
			if state == "maximum" || strings.HasSuffix(state, "saturated") {
				value.SIPRetry.RetriesSeen, value.SIPRetry.RecoveredCalls, value.SIPRetry.WindowExpiries = math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.SIPRetry.RejectedAttempts, value.SIPRetry.RejectedMedia = math.MaxUint64, math.MaxUint64
				value.PCAPWriter.ProtocolFinalizations, value.PCAPWriter.IdleFinalizations, value.PCAPWriter.CapacityFinalizations, value.PCAPWriter.ManualFinalizations = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.PCAPWriter.SuppressedLatePackets, value.PCAPWriter.FilenameCollisions, value.PCAPWriter.CallbackFailures, value.PCAPWriter.TombstoneCapacityEvictions = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.SIPRetry.Counters.CountersSaturated = state == "retry saturated"
				value.PCAPWriter.WriterCounters.CountersSaturated = state == "writer saturated"
				value.PCAPWriter.LifecycleCounters.CountersSaturated = state == "lifecycle saturated"
			}
			text := strings.Join(protocolDiagnosticLines(value), "\n")
			if state == "absent" || state == "empty" || state == "version zero" || state == "future" {
				require.Contains(t, text, "SIP retry counters: unavailable")
				require.Contains(t, text, "PCAP writer counters: unavailable")
				require.Contains(t, text, "PCAP lifecycle counters: unavailable")
				if state != "absent" {
					require.Contains(t, text, "Active PCAP writers: 0; retained tombstones: 0", "gauges remain available independently")
				}
				return
			}
			require.Contains(t, text, "SIP retry counter epoch: retry unsafe")
			require.NotContains(t, text, "retry\nunsafe")
			require.Contains(t, text, "PCAP writer counter epoch: writer")
			require.Contains(t, text, "PCAP lifecycle counter epoch: lifecycle")
			require.Contains(t, text, "Active PCAP writers: 0; retained tombstones: 0")
			if state == "zero" {
				require.Contains(t, text, "Retry observations: 0")
				require.Contains(t, text, "Protocol finalizations: 0")
				require.Contains(t, text, "Tombstone capacity evictions: 0")
				return
			}
			for _, group := range []struct {
				saturated bool
				names     []string
			}{
				{state == "retry saturated", []string{"Retry observations", "Recovered calls", "Retry window expiries", "Rejected retry attempts", "Rejected retry media"}},
				{state == "writer saturated", []string{"Protocol finalizations", "Idle finalizations", "Capacity finalizations", "Manual finalizations", "Suppressed late packet products", "Filename collisions", "Callback failures"}},
				{state == "lifecycle saturated", []string{"Tombstone capacity evictions"}},
			} {
				for _, name := range group.names {
					prefix := name + ": "
					if group.saturated {
						prefix += "at least "
					}
					require.Contains(t, text, prefix+"18446744073709551615")
				}
			}
		})
	}
}

func TestProtocolDiagnosticsOnlyActualStatisticsViewsAndReplacement(t *testing.T) {
	for _, view := range []SubView{SubViewOverview, SubViewDistributed} {
		s := NewStatisticsView()
		s.SetSize(180, 60)
		s.SetSubView(view)
		value := protocolDiagnosticFixture()
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", ProtocolDiagnostics: value}})
		value.SIPRetry.Counters.CounterEpoch = "mutated"
		s.PreparePresentation(true)
		out := ansi.Strip(s.View())
		require.Contains(t, out, "SIP retry counter epoch: retry unsafe")
		require.Contains(t, out, "Protocol finalizations: 0")
		require.Contains(t, out, "Tombstone capacity evictions: 0")
		require.NotContains(t, out, "No statistics available yet")
		require.NotContains(t, out, "No distributed nodes connected")
		require.Nil(t, s.stats)
		require.Zero(t, s.GetDistributedStats().TotalHunters)
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
		value = protocolDiagnosticFixture()
		value.SIPRetry.Counters.CounterEpoch = "successor"
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", ProtocolDiagnostics: value}})
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "SIP retry counter epoch: successor")
		require.NotContains(t, ansi.Strip(s.View()), "retry unsafe")
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver"}})
		s.PreparePresentation(true)
		require.False(t, s.HasDistributedData())
		require.Contains(t, ansi.Strip(s.View()), "No statistics available yet")
	}
}

func TestProtocolDiagnosticsNeverAlterSourceLossRatioAndNodesViewport(t *testing.T) {
	s := NewStatisticsView()
	value := protocolDiagnosticFixture()
	value.SIPRetry.RetriesSeen, value.PCAPWriter.SuppressedLatePackets = math.MaxUint64, math.MaxUint64
	value.SIPRetry.Counters.CountersSaturated, value.PCAPWriter.WriterCounters.CountersSaturated = true, true
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7, PCAPWriter: value.PCAPWriter}}, []ProcessorInfo{{Address: "receiver", ProtocolDiagnostics: value}})
	stats := s.GetDistributedStats()
	require.EqualValues(t, 20, stats.TotalPacketsCaptured)
	require.EqualValues(t, 7, stats.TotalPacketsDropped)
	require.InDelta(t, 35, stats.OverallDropRate, 1e-12)
	require.Equal(t, "source", stats.HunterContributions[0].CounterEpoch)
	n := NewNodesView()
	n.SetSize(180, 60)
	n.SetProcessors([]ProcessorInfo{{Address: "receiver", ProtocolDiagnostics: value}})
	n.selectedProcessorAddr = "receiver"
	value.PCAPWriter.WriterCounters.CounterEpoch = "changed"
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "PCAP writer counter epoch: writer")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.Greater(t, n.viewport.TotalLineCount(), n.viewport.Height)
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderProtocolDiagnostics(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
		n.viewport.GotoBottom()
		require.Positive(t, n.viewport.YOffset)
	}
}
