//go:build tui || all

package components

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestDropSummaryKeepsBackendAndBridgePopulationsSeparate(t *testing.T) {
	drops := NewDropStats()
	drops.SetKernelStats(10000, 100)
	drops.SetBufferDropStages(70, 30)
	drops.SetQueueDrops(100)
	drops.SetHunterDrops(100)
	drops.SetNetworkDrops(100)
	drops.UpdateFromBridgeStats(&BridgeStatistics{PacketsReceived: 10})
	got := drops.GetSummary()
	require.EqualValues(t, 500, got.TotalDrops, "legacy numeric count sum remains compatible")
	require.Equal(t, 1.0, got.KernelDropRate, "backend count must not be divided by bridge detail ingress")
	require.True(t, got.KernelDropRateAvailable)
	require.False(t, got.TotalDropRateAvailable, "overlapping stages cannot define unique packet loss")
	require.False(t, got.BufferDropRateAvailable)
	require.False(t, got.QueueDropRateAvailable)
	require.False(t, got.HunterDropRateAvailable)
	require.False(t, got.NetworkDropRateAvailable)
	require.Equal(t, HealthUnknown, diagnosticDropHealth(got.TotalDropRate, got.TotalDropRateAvailable))
	drops.Reset()
	got = drops.GetSummary()
	require.False(t, got.KernelDropRateAvailable)
	require.False(t, got.TotalDropRateAvailable)
}

func TestStatisticsDropPressureUsesOnlyAvailableSourceDenominators(t *testing.T) {
	yes, no := true, false
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{
		{ID: "reported", SourceStatsReported: &yes, PacketsCaptured: 100, PacketsDropped: 2},
		{ID: "legacy", PacketsCaptured: 100, PacketsDropped: 4},
		{ID: "missing", StatsUnavailable: true, PacketsCaptured: 999, PacketsDropped: 999},
		{ID: "unreported", SourceStatsReported: &no, PacketsCaptured: 999, PacketsDropped: 999},
		{ID: "no denominator", SourceStatsReported: &yes, PacketsDropped: 5},
	}, nil)
	got := view.GetDistributedStats()
	require.True(t, got.OverallDropRateAvailable)
	require.Equal(t, 3.0, got.OverallDropRate)
	require.Equal(t, 2, got.DropRateSources)
	for _, hunter := range got.HunterContributions {
		require.Equal(t, hunter.ID == "reported" || hunter.ID == "legacy", hunter.DropRateAvailable, hunter.ID)
	}
	rendered := ansi.Strip(view.renderDistributedSubView())
	require.Contains(t, rendered, "3.00% reported drops/captured record; 2/5 sources")
	require.Contains(t, rendered, "pressure heuristic, not unique packet loss")
	require.Contains(t, rendered, "Source availability: unknown (received snapshot)")
}

func TestStatisticsUnknownDropDenominatorIsNeutralAndReportedZeroIsKnown(t *testing.T) {
	for _, state := range []string{"missing", "unreported", "zero denominator", "reported zero"} {
		t.Run(state, func(t *testing.T) {
			reported := state != "unreported"
			hunter := HunterInfo{ID: "edge", SourceStatsReported: &reported}
			if state == "missing" {
				hunter.StatsUnavailable = true
			}
			if state == "reported zero" {
				hunter.PacketsCaptured = 100
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{hunter}, nil)
			got := view.GetDistributedStats()
			known := state == "reported zero"
			require.Equal(t, known, got.OverallDropRateAvailable)
			health := ansi.Strip(view.renderFleetHealthSummary())
			if known {
				require.Contains(t, health, "✓ Drop pressure")
				require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "0.00% reported drops/captured record; 1/1 sources")
			} else {
				require.Contains(t, health, "[?] Drop pressure")
				require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "ratio unavailable")
			}
		})
	}
}

func TestPacketTotalsQualifySourceCoverageAndSaturation(t *testing.T) {
	yes, no := true, false
	legacy := HunterInfo{ID: "legacy", PacketsCaptured: 100, PacketsForwarded: 90, PacketsDropped: 2, CaptureBufferSIPDemotions: 1}
	zero := HunterInfo{ID: "reported", SourceStatsReported: &yes}
	missing := HunterInfo{ID: "missing", StatsUnavailable: true, PacketsCaptured: 999, PacketsForwarded: 999, PacketsDropped: 999, CountersSaturated: &yes}
	unreported := missing
	unreported.ID, unreported.StatsUnavailable, unreported.SourceStatsReported = "unreported", false, &no
	saturated := HunterInfo{ID: "saturated", SourceStatsReported: &yes, CountersSaturated: &yes, PacketsCaptured: 8, PacketsForwarded: 5, PacketsDropped: 3}
	for _, tc := range []struct {
		name                         string
		sources                      []HunterInfo
		captured, forwarded, dropped uint64
		coverage                     PacketCounterCoverage
		exact                        bool
		rendered                     string
		rateSources                  int
	}{
		{"unavailable", []HunterInfo{missing, unreported}, 0, 0, 0, PacketCounterCoverage{Total: 2}, false, "unavailable", 0},
		{"measured zero", []HunterInfo{zero}, 0, 0, 0, PacketCounterCoverage{Reported: 1, Total: 1}, true, "0", 0},
		{"legacy", []HunterInfo{legacy}, 100, 90, 2, PacketCounterCoverage{Reported: 1, Total: 1}, true, "100", 1},
		{"partial", []HunterInfo{legacy, missing, unreported}, 100, 90, 2, PacketCounterCoverage{Reported: 1, Total: 3}, false, "100 (partial; 1/3 sources reported)", 1},
		{"saturated", []HunterInfo{saturated}, 8, 5, 3, PacketCounterCoverage{Reported: 1, Total: 1, Saturated: true}, false, "8 (lower bound)", 0},
		{"mixed", []HunterInfo{legacy, saturated, missing}, 108, 95, 5, PacketCounterCoverage{Reported: 2, Total: 3, Saturated: true}, false, "108 (lower bound) (partial; 2/3 sources reported)", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := NewStatisticsView()
			view.UpdateDistributedStats(tc.sources, []ProcessorInfo{{Address: "processor", Hunters: tc.sources}})
			got := view.GetDistributedStats()
			require.Equal(t, tc.coverage, got.PacketSources)
			require.Equal(t, tc.exact, got.PacketTotalsAvailable)
			require.Equal(t, tc.captured, got.TotalPacketsCaptured)
			require.Equal(t, tc.forwarded, got.TotalPacketsForwarded)
			require.Equal(t, tc.dropped, got.TotalPacketsDropped)
			require.Equal(t, tc.rateSources, got.DropRateSources)
			require.Equal(t, tc.rateSources > 0, got.OverallDropRateAvailable)
			summary := got.ProcessorSummaries[0]
			require.Equal(t, tc.coverage, summary.PacketSources)
			require.Equal(t, tc.exact, summary.PacketTotalsAvailable)
			require.Equal(t, tc.captured, summary.TotalPackets)
			require.Equal(t, tc.dropped, summary.TotalDropped)
			rendered := ansi.Strip(view.renderDistributedSubView())
			require.Contains(t, rendered, "Packets Captured:  "+tc.rendered+"\n")
			if !tc.exact {
				require.Contains(t, view.renderLoadDistribution(), "Unavailable")
			}
		})
	}
}

func TestStatisticsOverflowInvalidatesDropPressureAndCountPresentation(t *testing.T) {
	yes := true
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "a", SourceStatsReported: &yes, PacketsCaptured: math.MaxUint64, PacketsDropped: math.MaxUint64}, {ID: "b", SourceStatsReported: &yes, PacketsCaptured: 1, PacketsDropped: 1}}, nil)
	got := view.GetDistributedStats()
	require.False(t, got.PacketTotalsAvailable)
	require.False(t, got.OverallDropRateAvailable)
	rendered := ansi.Strip(view.renderDistributedSubView())
	require.Contains(t, rendered, "unavailable (aggregate overflow)")
	require.Contains(t, rendered, "ratio unavailable")
	require.Contains(t, ansi.Strip(view.renderFleetHealthSummary()), "[?] Drop pressure")
	require.Equal(t, "18446744073709551615", diagnosticPacketCount(math.MaxUint64, true), "valid large single counter must not render negative")
}

func TestDropPressureRetainsEstablishedThresholdsForAvailableRatios(t *testing.T) {
	for _, sample := range []struct {
		value float64
		want  HealthLevel
	}{{0, HealthGood}, {1, HealthWarning}, {5, HealthCritical}} {
		require.Equal(t, sample.want, diagnosticDropHealth(sample.value, true))
		require.Equal(t, HealthUnknown, diagnosticDropHealth(sample.value, false))
	}
}

func TestStatisticsDropJSONLabelsLegacyCrossStageArithmetic(t *testing.T) {
	view := NewStatisticsView()
	view.stats = &Statistics{TotalPackets: 100, ProtocolCounts: NewBoundedCounter(10), SourceCounts: NewBoundedCounter(10), DestCounts: NewBoundedCounter(10)}
	view.GetDropStats().SetKernelStats(1000, 10)
	view.GetDropStats().SetQueueDrops(20)
	encoded, err := view.ExportJSON()
	require.NoError(t, err)
	var output struct {
		Drops struct {
			TotalDrops int64  `json:"total_drops"`
			Available  bool   `json:"total_drop_rate_available"`
			Definition string `json:"definition"`
			Kernel     int64  `json:"kernel_reported_drops"`
			Queue      int64  `json:"queue_reported_drops"`
		} `json:"drops"`
	}
	require.NoError(t, json.Unmarshal(encoded, &output))
	require.EqualValues(t, 30, output.Drops.TotalDrops)
	require.False(t, output.Drops.Available)
	require.EqualValues(t, 10, output.Drops.Kernel)
	require.EqualValues(t, 20, output.Drops.Queue)
	require.Contains(t, output.Drops.Definition, "not unique packet loss")
}

func TestFleetPacketTotalsQualifyRepeatedSourceReports(t *testing.T) {
	older := HunterInfo{ID: "edge", ProcessorAddr: "old", CounterEpoch: "edge-run", PacketsCaptured: 100, PacketsForwarded: 90, PacketsDropped: 8, CaptureBufferRegularDrops: 3, BatchChannelDrops: 5, CaptureBufferSIPDemotions: 1}
	current := HunterInfo{ID: "edge", ProcessorAddr: "active", CounterEpoch: "edge-run", PacketsCaptured: 150, PacketsForwarded: 130, PacketsDropped: 12, CaptureBufferRegularDrops: 5, BatchChannelDrops: 7, CaptureBufferSIPDemotions: 2}
	other := HunterInfo{ID: "other", ProcessorAddr: "active", CounterEpoch: "other-run", PacketsCaptured: 50, PacketsForwarded: 40, PacketsDropped: 2, CaptureBufferRegularDrops: 1, BatchChannelDrops: 1, CaptureBufferSIPDemotions: 1}
	yes := true
	for _, tc := range []struct {
		name               string
		modify             func(*HunterInfo)
		partial, saturated bool
	}{
		{name: "same epoch"},
		{name: "unknown epoch", modify: func(h *HunterInfo) { h.CounterEpoch = "" }, partial: true},
		{name: "different epoch", modify: func(h *HunterInfo) { h.CounterEpoch = "previous-run" }, partial: true},
		{name: "incomparable snapshots", modify: func(h *HunterInfo) { h.PacketsForwarded = 131 }, partial: true},
		{name: "unavailable snapshot", modify: func(h *HunterInfo) { h.StatsUnavailable = true }},
		{name: "saturated source", modify: func(h *HunterInfo) { h.CountersSaturated = &yes }, saturated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := older
			if tc.modify != nil {
				tc.modify(&stale)
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{current, other, stale}, []ProcessorInfo{
				{Address: "active", Hunters: []HunterInfo{current, other}}, {Address: "old", Hunters: []HunterInfo{stale}},
			})
			got := view.GetDistributedStats()
			require.Len(t, got.HunterContributions, 3)
			require.Equal(t, 2, got.PacketSources.Total)
			require.EqualValues(t, 200, got.ProcessorSummaries[0].TotalPackets)
			if tc.partial {
				require.Equal(t, 1, got.PacketSources.Reported)
				require.EqualValues(t, 50, got.TotalPacketsCaptured)
				require.EqualValues(t, 40, got.TotalPacketsForwarded)
				require.EqualValues(t, 2, got.TotalPacketsDropped)
				require.EqualValues(t, 1, got.TotalSIPDemotions)
				require.False(t, got.PacketTotalsAvailable)
				require.Equal(t, 1, got.DropRateSources)
				require.InDelta(t, 4, got.OverallDropRate, 1e-12)
				return
			}
			require.Equal(t, 2, got.PacketSources.Reported)
			require.EqualValues(t, 200, got.TotalPacketsCaptured)
			require.EqualValues(t, 170, got.TotalPacketsForwarded)
			require.EqualValues(t, 14, got.TotalPacketsDropped)
			require.EqualValues(t, 3, got.TotalSIPDemotions)
			if tc.saturated {
				require.True(t, got.PacketSources.Saturated)
				require.False(t, got.PacketTotalsAvailable)
				require.Equal(t, 1, got.DropRateSources)
				require.InDelta(t, 4, got.OverallDropRate, 1e-12)
				return
			}
			require.True(t, got.PacketTotalsAvailable)
			require.Equal(t, 2, got.DropRateSources)
			require.InDelta(t, 7, got.OverallDropRate, 1e-12)
			require.InDelta(t, 100, got.HunterContributions[0].Contribution+got.HunterContributions[1].Contribution+got.HunterContributions[2].Contribution, 1e-12)
			rendered := ansi.Strip(view.renderDistributedSubView())
			require.Contains(t, rendered, "7.00% reported drops/captured record; 2/2 sources")
			require.Contains(t, rendered, "Capture buffer: regular 6, SIP 0")
			require.Contains(t, rendered, "Legacy processing/delivery: 8")
		})
	}
}

func TestStatisticsIndependentPacketTotalOverflow(t *testing.T) {
	const overflow = "unavailable (aggregate overflow)"
	for _, tc := range []struct {
		name                         string
		high                         HunterInfo
		captured, forwarded, dropped string
		capturedOK, rateOK           bool
	}{
		{"captured", HunterInfo{PacketsCaptured: math.MaxUint64, PacketsForwarded: 4, PacketsDropped: 1}, overflow, "5", "2", false, false},
		{"forwarded", HunterInfo{PacketsCaptured: 9, PacketsForwarded: math.MaxUint64, PacketsDropped: 1}, "10", overflow, "2", true, true},
		{"dropped", HunterInfo{PacketsCaptured: 9, PacketsForwarded: 4, PacketsDropped: math.MaxUint64}, "10", "5", overflow, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.high.ID = "west"
			hunters := []HunterInfo{tc.high, {ID: "east", PacketsCaptured: 1, PacketsForwarded: 1, PacketsDropped: 1}}
			view := NewStatisticsView()
			view.UpdateDistributedStats(hunters, []ProcessorInfo{{Address: "site", Hunters: hunters}})
			ds := view.GetDistributedStats()
			require.False(t, ds.PacketTotalsAvailable)
			require.True(t, ds.PacketSources.Overflow)
			require.Equal(t, tc.rateOK, ds.OverallDropRateAvailable)
			if tc.rateOK {
				require.Equal(t, 20.0, ds.OverallDropRate)
			}
			summary := ds.ProcessorSummaries[0]
			require.Equal(t, tc.captured == overflow, summary.PacketSources.CapturedOverflow)
			require.Equal(t, tc.dropped == overflow, summary.PacketSources.DroppedOverflow)
			result := ansi.Strip(view.renderDistributedSubView())
			require.Contains(t, result, "Packets Captured:  "+tc.captured+"\n")
			require.Contains(t, result, "Packets Forwarded: "+tc.forwarded+"\n")
			require.Contains(t, result, "Reported drops:    "+tc.dropped+" (")
			load := ansi.Strip(view.renderLoadDistribution())
			if tc.capturedOK {
				require.Contains(t, load, "90.0%")
				require.Contains(t, load, "10.0%")
			} else {
				require.Contains(t, load, "Unavailable")
			}
		})
	}
}

func TestStatisticsDropPressureUsesOnlySourcesWithCapturedRecords(t *testing.T) {
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{
		{ID: "observed", PacketsCaptured: 10, PacketsDropped: 1},
		{ID: "no-denominator", PacketsDropped: math.MaxUint64},
	}, nil)
	ds := view.GetDistributedStats()
	require.False(t, ds.PacketTotalsAvailable)
	require.True(t, ds.OverallDropRateAvailable)
	require.Equal(t, 10.0, ds.OverallDropRate)
	require.Equal(t, 1, ds.DropRateSources)
	require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "10.00% reported drops/captured record; 1/2 sources")
}
