//go:build tui || all

package components

import (
	"math"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestStatisticsStageLossCountersRemainSeparateAndNeverChangePacketRates(t *testing.T) {
	view := NewStatisticsView()
	reported := true
	input := HunterInfo{SourceStatsReported: &reported, ID: "edge", ProcessorAddr: "processor", PacketsCaptured: 100, PacketsDropped: 7, CaptureLosses: 11, AnalysisLosses: 12, QueueLosses: 13, UnsupportedKindLosses: 14, TransportLosses: math.MaxUint64}
	view.UpdateDistributedStats([]HunterInfo{input}, nil)
	stats := view.GetDistributedStats()
	require.InDelta(t, 7.0, stats.OverallDropRate, 1e-12, "stage counts do not enter packet drop arithmetic")
	require.EqualValues(t, 7, stats.TotalPacketsDropped)
	require.Len(t, stats.HunterContributions, 1)
	got := stats.HunterContributions[0]
	require.Equal(t, []uint64{11, 12, 13, 14, math.MaxUint64}, []uint64{got.CaptureLosses, got.AnalysisLosses, got.QueueLosses, got.UnsupportedKindLosses, got.TransportLosses})
	rendered := ansi.Strip(view.renderHunterStageLosses())
	for _, text := range []string{"Hunter stage losses", "edge [processor]", "Capture: 11", "Analysis: 12", "Queue: 13", "Unsupported kind: 14", "Transport: 18446744073709551615", "counts can overlap and use different units", "analysis opportunities/refusals"} {
		require.Contains(t, rendered, text)
	}
	require.NotContains(t, rendered, "%")
	require.NotContains(t, rendered, "Total")
	require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "Hunter stage losses", "detail section is reachable in distributed statistics")
}

func TestStatisticsStageLossesDistinguishUnavailableAndReportedZero(t *testing.T) {
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "missing", ProcessorAddr: "owner", StatsUnavailable: true, CaptureLosses: 999, AnalysisLosses: 999, QueueLosses: 999, UnsupportedKindLosses: 999, TransportLosses: 999}}, nil)
	view.GetDistributedStats()
	rendered := ansi.Strip(view.renderHunterStageLosses())
	require.Contains(t, rendered, "missing [owner]")
	require.Contains(t, rendered, "Stage counters: unavailable")
	require.NotContains(t, rendered, "999", "stale retained values cannot masquerade as current stats")
	require.NotContains(t, rendered, "Capture: 0")
	reported := true
	view.UpdateDistributedStats([]HunterInfo{{ID: "zero", ProcessorAddr: "owner", SourceStatsReported: &reported}}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterStageLosses())
	require.NotContains(t, rendered, "unavailable")
	for _, name := range []string{"Capture", "Analysis", "Queue", "Unsupported kind", "Transport"} {
		require.Contains(t, rendered, name+": 0")
	}
	view.UpdateDistributedStats(nil, nil)
	view.GetDistributedStats()
	require.Empty(t, view.renderHunterStageLosses())
}

func TestStatisticsStageLossSourceAvailabilityTriStateAndOwnedSnapshot(t *testing.T) {
	view := NewStatisticsView()
	reported := false
	source := HunterInfo{ID: "synthetic", ProcessorAddr: "owner", SourceStatsReported: &reported, CaptureLosses: 999, AnalysisLosses: 999, QueueLosses: 999, UnsupportedKindLosses: 999, TransportLosses: 999}
	view.UpdateDistributedStats([]HunterInfo{source}, nil)
	reported = true // The producer may replace/reuse its availability fact while hidden.
	stats := view.GetDistributedStats()
	require.NotNil(t, stats.HunterContributions[0].SourceStatsReported)
	require.False(t, *stats.HunterContributions[0].SourceStatsReported)
	rendered := ansi.Strip(view.renderHunterStageLosses())
	require.Contains(t, rendered, "Stage counters: unavailable (source not reported)")
	require.NotContains(t, rendered, "999")
	require.NotContains(t, rendered, "Capture: 0")
	source.ID = "legacy"
	source.SourceStatsReported = nil
	view.UpdateDistributedStats([]HunterInfo{source}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterStageLosses())
	require.Contains(t, rendered, "Source availability: unknown (received snapshot)")
	require.Contains(t, rendered, "Capture: 999")
	require.Contains(t, rendered, "Analysis: 999")
	require.NotContains(t, rendered, "Stage counters: unavailable")
	source.ID = "reported"
	source.SourceStatsReported = &reported
	view.UpdateDistributedStats([]HunterInfo{source}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterStageLosses())
	require.NotContains(t, rendered, "unknown")
	require.NotContains(t, rendered, "unavailable")
	require.Contains(t, rendered, "Capture: 999")
	source.StatsUnavailable = true
	view.UpdateDistributedStats([]HunterInfo{source}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterStageLosses())
	require.Contains(t, rendered, "Stage counters: unavailable")
	require.NotContains(t, rendered, "999", "a source flag cannot supply a missing stats object")
}
