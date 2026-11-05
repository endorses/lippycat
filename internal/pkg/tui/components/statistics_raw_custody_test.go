//go:build tui || all

package components

import (
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestStatisticsRawCustodyOwnsSnapshotAndShowsLastKnownUncertainty(t *testing.T) {
	view := NewStatisticsView()
	raw := &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), QueuedRecords: 2, QueuedBytes: 4096, LastSequence: 7, AckedSequence: 5, PendingLossRanges: 1, OldestAgeState: "restored_unknown", DurabilityUncertain: true, CleanupFault: true, Closed: true}
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge", ProcessorAddr: "central", RawPackets: raw}}, nil)
	raw.LastSequence = 999
	*raw.SpoolStateReported = false
	stats := view.GetDistributedStats()
	require.EqualValues(t, 7, stats.HunterContributions[0].RawPackets.LastSequence)
	rendered := ansi.Strip(view.renderHunterRawCustody())
	for _, want := range []string{"Reliable packet custody", "edge [central]", "per producer, not packet rates", "durability uncertain (last known gauges)", "cleanup fault: true; closed: true", "Local sequence frontier: 7", "Acknowledged sequence: 5", "Pending loss ranges: 1", "Retained records: 2; retained bytes: 4096", "Oldest retained age: unknown (restored records)"} {
		require.Contains(t, rendered, want)
	}
	require.NotContains(t, rendered, "999")
	require.NotContains(t, rendered, "replayed", "legacy acknowledged packet count is not a retry count")
	require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "Reliable packet custody")
}

func TestStatisticsRawCustodyPreservesAvailabilityAndAgeStates(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		raw                     *management.RawPacketStatus
		unavailable, unreported bool
		want                    string
	}{
		{name: "absent", want: "Retained custody: unavailable"},
		{name: "unavailable source", raw: &management.RawPacketStatus{}, unavailable: true, want: "Retained custody: unavailable"},
		{name: "unreported source", raw: &management.RawPacketStatus{}, unreported: true, want: "Retained custody: unavailable"},
		{name: "legacy", raw: &management.RawPacketStatus{OldestAgeNs: 123}, want: "Oldest retained age: unknown (legacy snapshot)"},
		{name: "no owner", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(false)}, want: "Retained custody: no spool owner reported"},
		{name: "empty", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "empty"}, want: "Oldest retained age: empty queue"},
		{name: "measured zero", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "known", QueuedRecords: 1}, want: "Oldest retained age: 0s"},
		{name: "known", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "known", QueuedRecords: 1, OldestAgeNs: 1500000000}, want: "Oldest retained age: 1.5s"},
		{name: "unavailable age", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "unavailable"}, want: "Oldest retained age: unavailable"},
		{name: "future state", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "future\nstate"}, want: "Oldest retained age: unknown (unsupported state)"},
		{name: "invalid age", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "known", QueuedRecords: 1, OldestAgeNs: -1}, want: "Oldest retained age: unavailable (inconsistent snapshot)"},
		{name: "false empty", raw: &management.RawPacketStatus{SpoolStateReported: proto.Bool(true), OldestAgeState: "empty", QueuedRecords: 1}, want: "Oldest retained age: unavailable (inconsistent snapshot)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := NewStatisticsView()
			hunter := HunterInfo{ID: "edge\nspoof", RawPackets: tc.raw, StatsUnavailable: tc.unavailable}
			if tc.unreported {
				hunter.SourceStatsReported = proto.Bool(false)
			}
			view.UpdateDistributedStats([]HunterInfo{hunter}, nil)
			view.GetDistributedStats()
			rendered := ansi.Strip(view.renderHunterRawCustody())
			require.Contains(t, rendered, tc.want)
			require.Contains(t, rendered, "edge spoof")
			require.NotContains(t, rendered, "future\nstate")
		})
	}
}
