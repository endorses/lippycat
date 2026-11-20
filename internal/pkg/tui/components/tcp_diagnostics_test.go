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

func TestTCPDiagnosticPresentationAvailabilityMaximumAndSourceIndependence(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "overflow"} {
		value := types.TCPDiagnostics{Counters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "tcp\nunsafe"}}
		switch state {
		case "absent":
			value.Counters = nil
		case "empty":
			value.Counters.CounterEpoch = ""
		case "future":
			value.Counters.Version = 99
		case "maximum", "overflow":
			value.EstablishedIdleRetentions, value.PreRearmDiscardedChunks, value.RearmRejectedChunks, value.RearmKeepaliveChunks = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
			value.OrphanControls, value.AcceptRejectedControls, value.ReplacementDroppedBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64
			value.Counters.CountersSaturated = state == "overflow"
		}
		text := strings.Join(tcpDiagnosticLines(value, true), "\n")
		if state == "absent" || state == "empty" || state == "future" {
			require.Equal(t, "TCP SIP counters: unavailable", text)
			continue
		}
		require.Contains(t, text, "TCP SIP counter epoch: tcp unsafe")
		require.NotContains(t, text, "tcp\nunsafe")
		for _, name := range []string{"Established idle retentions", "Pre-rearm discarded chunks", "Rearm rejected chunks", "Rearm keepalive chunks", "Orphan controls", "Accept-rejected controls", "Replacement discarded bytes"} {
			want := name + ": "
			if state == "zero" {
				want += "0"
			} else {
				if state == "overflow" {
					want += "at least "
				}
				want += "18446744073709551615"
			}
			require.Contains(t, text, want)
		}
	}
	h := HunterInfo{ID: "edge", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7,
		TCPCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "tcp", CountersSaturated: true}, TCPOrphanControls: math.MaxUint64}
	s := NewStatisticsView()
	s.SetSize(180, 70)
	s.SetSubView(SubViewDistributed)
	s.UpdateDistributedStats([]HunterInfo{h}, nil)
	h.TCPCounters.CounterEpoch = "changed"
	s.PreparePresentation(true)
	s.viewport.GotoBottom() // The per-owner diagnostics follow the fleet sections.
	text := ansi.Strip(s.View())
	require.Contains(t, text, "TCP SIP counter epoch: tcp")
	require.Contains(t, text, "Orphan controls: at least 18446744073709551615")
	require.Equal(t, "source", s.GetDistributedStats().HunterContributions[0].CounterEpoch)
	require.Nil(t, s.GetDistributedStats().HunterContributions[0].CountersSaturated)
	require.InDelta(t, 35, s.GetDistributedStats().OverallDropRate, 1e-12)
	require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge"}}, nil)
	s.PreparePresentation(true)
	s.viewport.GotoBottom()
	require.Contains(t, ansi.Strip(s.View()), "TCP SIP counters: unavailable")
	require.NotContains(t, ansi.Strip(s.View()), "counter epoch: tcp")
}

func TestTCPDiagnosticsLocalMeasuredZeroAndRemoteNodesActualViews(t *testing.T) {
	value := types.TCPDiagnostics{Counters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "local"}}
	s := NewStatisticsView()
	s.SetSize(180, 60)
	s.SetBridgeStats(&BridgeStatistics{TCPDiagnostics: value})
	value.Counters.CounterEpoch = "changed"
	s.PreparePresentation(true)
	require.Contains(t, ansi.Strip(s.View()), "TCP SIP counter epoch: local")
	require.Contains(t, ansi.Strip(s.View()), "Orphan controls: 0")
	require.Nil(t, s.stats)
	s.SetBridgeStats(nil)
	s.PreparePresentation(true)
	require.Contains(t, ansi.Strip(s.View()), "No statistics available yet")
	n := NewNodesView()
	n.SetSize(180, 70)
	h := HunterInfo{ID: "edge", ProcessorAddr: "receiver", TCPCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "remote"}, TCPReplacementDroppedBytes: 7}
	n.SetProcessors([]ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{h}}})
	n.selectedProcessorAddr = "receiver"
	h.TCPCounters.CounterEpoch = "changed"
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "TCP SIP counter epoch: remote")
	require.Contains(t, ansi.Strip(n.View()), "Replacement discarded bytes: 7")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderTCPDiagnostics(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
}
