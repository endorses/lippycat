//go:build tui || all

package nodesview

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCounterHighlightsRequireComparableSourceLifetimes(t *testing.T) {
	for _, epochs := range [][2]string{{"first", "second"}, {"first", ""}, {"", "first"}} {
		t.Run(epochs[0]+"_to_"+epochs[1], func(t *testing.T) {
			now := time.Unix(100, 0)
			processors, key := trackerFixture()
			hunter := &processors[0].Hunters[0]
			hunter.CounterEpoch = epochs[0]
			var tracker ChangeTracker
			tracker.Observe(processors, now)
			hunter.PacketsCaptured, hunter.PacketsForwarded = 100, 100
			tracker.Observe(processors, now)
			require.True(t, tracker.Snapshot()[key].Activity)
			hunter.CounterEpoch = epochs[1]
			hunter.PacketsCaptured, hunter.PacketsForwarded = 200, 200
			hunter.ActiveFilters++
			tracker.Observe(processors, now)
			got := tracker.Snapshot()[key]
			require.False(t, got.Activity, "a replacement's larger total is a new baseline, not comparable growth")
			require.False(t, got.CapturedChanged)
			require.False(t, got.ForwardedChanged)
			require.True(t, got.FiltersChanged, "source counter identity does not reset independent filter observations")
			hunter.PacketsCaptured, hunter.PacketsForwarded = 300, 300
			tracker.Observe(processors, now)
			require.True(t, tracker.Snapshot()[key].Activity, "growth in the newly observed lifetime resumes ordinary activity")
		})
	}
}

func TestSaturatedCounterSnapshotsDoNotCreateActivityAccents(t *testing.T) {
	now := time.Unix(100, 0)
	processors, key := trackerFixture()
	hunter := &processors[0].Hunters[0]
	hunter.CounterEpoch, hunter.CountersSaturated = "first", proto.Bool(false)
	var tracker ChangeTracker
	tracker.Observe(processors, now)
	hunter.CountersSaturated = proto.Bool(true)
	hunter.PacketsCaptured, hunter.PacketsForwarded = 100, 100
	hunter.ActiveFilters++
	tracker.Observe(processors, now)
	got := tracker.Snapshot()[key]
	require.False(t, got.Activity)
	require.False(t, got.CapturedChanged)
	require.False(t, got.ForwardedChanged)
	require.True(t, got.FiltersChanged)
	hunter.CounterEpoch, hunter.CountersSaturated = "replacement", proto.Bool(false)
	hunter.PacketsCaptured, hunter.PacketsForwarded = 200, 200
	tracker.Observe(processors, now)
	require.False(t, tracker.Snapshot()[key].Activity)
	hunter.PacketsCaptured, hunter.PacketsForwarded = 300, 300
	tracker.Observe(processors, now)
	require.True(t, tracker.Snapshot()[key].Activity)
}

func TestAwaitingHeartbeatClearsCompactActivityBaseline(t *testing.T) {
	now := time.Unix(100, 0)
	processors, key := trackerFixture()
	h := &processors[0].Hunters[0]
	var tracker ChangeTracker
	tracker.Observe(processors, now)
	h.PacketsCaptured++
	tracker.Observe(processors, now)
	require.True(t, tracker.Snapshot()[key].Activity)
	h.SourceStatsReported = proto.Bool(false)
	tracker.Observe(processors, now)
	require.False(t, tracker.Snapshot()[key].Activity)
	h.SourceStatsReported = proto.Bool(true)
	h.PacketsCaptured += 100
	tracker.Observe(processors, now)
	require.False(t, tracker.Snapshot()[key].Activity)
	h.PacketsCaptured++
	tracker.Observe(processors, now)
	require.True(t, tracker.Snapshot()[key].Activity)
}
