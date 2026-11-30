//go:build tui || all

package components

import (
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestStatisticsHealthOwnsSelectionAndNeverOverridesReportedFault(t *testing.T) {
	view := NewStatisticsView()
	selection := &management.ProcessorSelectionStatus{State: "connected", Reason: "transport ready", ActiveEndpoint: "processor:55555", Candidates: []string{"processor:55555"}}
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge", ProcessorAddr: "central", Status: management.HunterStatus_STATUS_ERROR, ProcessorSelection: selection}}, nil)
	selection.State, selection.Reason, selection.Candidates[0] = "retrying", "reused", "changed"
	stats := view.GetDistributedStats()
	require.Equal(t, 1, stats.ErrorHunters)
	require.Equal(t, "connected", stats.HunterContributions[0].ProcessorSelection.State)
	require.Equal(t, "processor:55555", stats.HunterContributions[0].ProcessorSelection.Candidates[0])
	rendered := ansi.Strip(view.renderHunterHealth())
	for _, want := range []string{"Hunter health", "edge [central]", "Reported health: error", "Processor selection: connected", "Reason: transport ready", "Active endpoint: processor:55555", "do not prove source activation or current authority"} {
		require.Contains(t, rendered, want)
	}
	require.NotContains(t, rendered, "Reported health: healthy")
	require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "Hunter health", "health context is reachable in remote statistics")
}

func TestStatisticsFailoverCountOverflowQualification(t *testing.T) {
	for _, tc := range []struct {
		marker *bool
		text   string
	}{
		{nil, "18446744073709551615 (overflow unknown)"},
		{proto.Bool(false), "18446744073709551615"},
		{proto.Bool(true), "at least 18446744073709551615"},
	} {
		view := NewStatisticsView()
		view.UpdateDistributedStats([]HunterInfo{{ID: "edge", ProcessorSelection: &management.ProcessorSelectionStatus{FailoverCount: math.MaxUint64, FailoverCountSaturated: tc.marker}}}, nil)
		view.GetDistributedStats()
		require.Contains(t, ansi.Strip(view.renderHunterHealth()), "Processor failovers: "+tc.text+"\n")
	}
}

func TestStatisticsHealthShowsPendingStoppingAndUnavailableSelection(t *testing.T) {
	view := NewStatisticsView()
	unreported := false
	view.UpdateDistributedStats([]HunterInfo{{ID: "pending", Status: management.HunterStatus_STATUS_WARNING, SourceStatsReported: &unreported}}, nil)
	view.GetDistributedStats()
	rendered := ansi.Strip(view.renderHunterHealth())
	for _, want := range []string{"Reported health: warning", "Awaiting source statistics", "Processor selection: unavailable"} {
		require.Contains(t, rendered, want)
	}
	view.UpdateDistributedStats([]HunterInfo{{ID: "stopping", Status: management.HunterStatus_STATUS_STOPPING, ProcessorSelection: &management.ProcessorSelectionStatus{State: "stopping"}}}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterHealth())
	require.Contains(t, rendered, "Reported health: stopping")
	require.Contains(t, rendered, "Processor selection: stopping")
	view.UpdateDistributedStats([]HunterInfo{{ID: "unknown", ProcessorSelection: &management.ProcessorSelectionStatus{}}}, nil)
	view.GetDistributedStats()
	require.Contains(t, ansi.Strip(view.renderHunterHealth()), "Processor selection: unknown (reported)")
	view.UpdateDistributedStats(nil, nil)
	view.GetDistributedStats()
	require.Empty(t, view.renderHunterHealth())
}

func TestStatisticsHealthSanitizesAndBoundsReceivedDetails(t *testing.T) {
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge\nspoof", ProcessorSelection: &management.ProcessorSelectionStatus{State: "retrying\x1b[31m", Reason: strings.Repeat("reason", 2000), AttemptEndpoint: "one\r\ntwo"}}}, nil)
	view.GetDistributedStats()
	rendered := ansi.Strip(view.renderHunterHealth())
	require.Contains(t, rendered, "edge spoof")
	require.Contains(t, rendered, "Attempt endpoint: one  two")
	require.NotContains(t, rendered, "\x1b")
	require.Less(t, len(rendered), 2000, "received diagnostic fields use the existing presentation bound")
}
