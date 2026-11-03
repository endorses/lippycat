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
