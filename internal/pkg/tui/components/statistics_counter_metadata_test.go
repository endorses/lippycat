//go:build tui || all

package components

import (
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestStatisticsCounterMetadataWarnsWithoutInventingLegacySaturation(t *testing.T) {
	for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		view := NewStatisticsView()
		view.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "collector\nspoof", CountersSaturated: saturated, PacketsCaptured: 10, PacketsDropped: 1}}, nil)
		wantSaturated := saturated != nil && *saturated
		if saturated != nil {
			*saturated = !*saturated
		}
		got := view.GetDistributedStats()
		require.Equal(t, !wantSaturated, got.HunterContributions[0].DropRateAvailable, "lower-bound counts cannot supply an exact pressure ratio")
		rendered := ansi.Strip(view.renderHunterStageLosses())
		require.NotContains(t, rendered, "collector\nspoof", "remote lifetime text must not inject terminal lines")
		if wantSaturated {
			require.Contains(t, rendered, "WARNING: Cumulative source counters saturated; values are lower bounds.")
		} else if saturated == nil {
			require.Contains(t, rendered, "Counter saturation: unknown")
		} else {
			require.Contains(t, rendered, "Counter saturation: none reported")
		}
	}
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "legacy"}}, nil)
	view.GetDistributedStats()
	require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "Counter lifetime: unknown")
}
