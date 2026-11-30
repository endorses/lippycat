//go:build tui || all

package components

import (
	"math"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestStatisticsQualifiesFleetResourcesByReportingSource(t *testing.T) {
	const (
		finite    = management.MemoryLimitState_MEMORY_LIMIT_FINITE
		unlimited = management.MemoryLimitState_MEMORY_LIMIT_UNLIMITED
	)
	hunters := []HunterInfo{
		{ID: "finite", CPUPercent: 60, MetricsSampleTimeNS: 1, MemoryRSSAvailable: true, MemoryRSSBytes: 10, MemoryLimitState: finite, MemoryLimitBytes: 100},
		{ID: "unlimited", CPUPercent: 0, MetricsSampleTimeNS: 2, MemoryRSSAvailable: true, MemoryRSSBytes: 90, MemoryLimitState: unlimited},
		{ID: "unreported", SourceStatsReported: proto.Bool(false), CPUPercent: 0, MetricsSampleTimeNS: 3, MemoryRSSAvailable: true, MemoryRSSBytes: 700, MemoryLimitState: finite, MemoryLimitBytes: 100},
		{ID: "missing", StatsUnavailable: true, CPUPercent: 100, MetricsSampleTimeNS: 4, MemoryRSSAvailable: true, MemoryRSSBytes: 800, MemoryLimitState: finite, MemoryLimitBytes: 100},
		{ID: "failed RSS", CPUPercent: -1, MetricsSampleTimeNS: 5, MemoryRSSBytes: 999, MemoryLimitState: finite, MemoryLimitBytes: 1000},
	}
	view := NewStatisticsView()
	view.UpdateDistributedStats(hunters, []ProcessorInfo{{Address: "receiver", Hunters: hunters}})
	got := view.GetDistributedStats()
	require.Equal(t, 2, got.FleetCPUSources)
	require.Equal(t, 30.0, got.FleetCPUPercent)
	require.True(t, got.MemoryTotalsAvailable)
	require.EqualValues(t, 100, got.FleetMemoryRSS)
	require.Equal(t, 2, got.FleetMemorySources)
	require.True(t, got.FleetMemoryPressureAvailable)
	require.Equal(t, 1, got.FleetFiniteMemorySources)
	require.EqualValues(t, 100, got.FleetMemoryLimit)
	require.Equal(t, 10.0, got.FleetMemoryPercent)
	require.Len(t, got.ProcessorSummaries, 1)
	require.Equal(t, 30.0, got.ProcessorSummaries[0].AvgCPUPercent)
	require.EqualValues(t, 100, got.ProcessorSummaries[0].TotalMemoryRSS)
	require.EqualValues(t, 100, got.ProcessorSummaries[0].TotalMemoryLimit)
	require.True(t, got.ProcessorSummaries[0].MemoryTotalsAvailable)
	rendered := ansi.Strip(view.renderDistributedSubView())
	require.Contains(t, rendered, "30.0% (2/5 sources reported CPU)")
	require.Contains(t, rendered, "100 B (2/5 sources reported RSS)")
	require.Contains(t, rendered, "10.0% of 100 B (1/5 sources with usable limits)")
	require.Contains(t, ansi.Strip(view.renderFleetHealthSummary()), "✓ Finite memory")
}

func TestStatisticsResourceZeroUnknownLegacyAndOverflow(t *testing.T) {
	const finite = management.MemoryLimitState_MEMORY_LIMIT_FINITE
	for _, tc := range []struct {
		name      string
		hunters   []HunterInfo
		cpu, rss  bool
		pressure  bool
		wantRatio float64
	}{
		{name: "absent metrics", hunters: []HunterInfo{{ID: "edge"}}},
		{name: "invalid CPU and future limit state", hunters: []HunterInfo{{CPUPercent: math.Inf(1), MemoryRSSAvailable: true, MemoryRSSBytes: 1, MemoryLimitState: management.MemoryLimitState(42), MemoryLimitBytes: 100}}, rss: true},
		{name: "measured zero", hunters: []HunterInfo{{MetricsSampleTimeNS: 1, MemoryRSSAvailable: true, MemoryLimitState: finite, MemoryLimitBytes: 100}}, cpu: true, rss: true, pressure: true},
		{name: "zero limit", hunters: []HunterInfo{{MemoryRSSAvailable: true, MemoryLimitState: finite}}, rss: true},
		{name: "unknown limit with available RSS", hunters: []HunterInfo{{MemoryRSSAvailable: true, MemoryLimitBytes: 100, MemoryRSSBytes: 50}}, rss: true},
		{name: "positive legacy readings", hunters: []HunterInfo{{CPUPercent: 50, MemoryRSSBytes: 30, MemoryLimitBytes: 100}}, cpu: true, rss: true, pressure: true, wantRatio: 30},
		{name: "overflowing limits with available RSS", hunters: []HunterInfo{{MemoryRSSAvailable: true, MemoryRSSBytes: 1, MemoryLimitState: finite, MemoryLimitBytes: math.MaxUint64}, {MemoryRSSAvailable: true, MemoryRSSBytes: 1, MemoryLimitState: finite, MemoryLimitBytes: 1}}, rss: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := NewStatisticsView()
			view.UpdateDistributedStats(tc.hunters, nil)
			got := view.GetDistributedStats()
			require.Equal(t, tc.cpu, got.FleetCPUSources > 0)
			require.Equal(t, tc.rss, got.MemoryTotalsAvailable)
			require.Equal(t, tc.pressure, got.FleetMemoryPressureAvailable)
			require.Equal(t, tc.wantRatio, got.FleetMemoryPercent)
			rendered := ansi.Strip(view.renderDistributedSubView())
			if !tc.cpu {
				require.Contains(t, rendered, "Avg CPU Usage:     N/A")
			}
			if !tc.rss {
				require.Contains(t, rendered, "Total Memory RSS:  unavailable")
			}
			if !tc.pressure {
				require.Zero(t, got.FleetMemoryLimit)
				require.Contains(t, rendered, "Finite memory pressure: unavailable")
			}
			if tc.name == "measured zero" {
				require.Contains(t, rendered, "0.0% of 100 B")
				require.Contains(t, rendered, "Total Memory RSS:  0 B")
			}
		})
	}
}
