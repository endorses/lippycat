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

func TestRawDeliveryCountersRemainDistinctAndOwnTheirEpoch(t *testing.T) {
	view := NewStatisticsView()
	counters := &management.RawPacketDeliveryCounters{Epoch: "epoch-one", BatchSendAttempts: 2, PacketProductSendAttempts: 3, RepeatBatchSendAttempts: 4, RepeatPacketProductSendAttempts: 5, AcknowledgedBatches: 6, AcknowledgedPacketProducts: 7, ExactDuplicateBatchReceipts: 8, ExactDuplicateLossReceipts: 9, LossSendAttempts: 10, AcknowledgedLossReceipts: 11, Saturated: true, UnclassifiedBatchSendAttempts: 12, UnclassifiedPacketProductSendAttempts: math.MaxUint64}
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge", RawPackets: &management.RawPacketStatus{ProducerSessionId: "producer", DestinationId: "receiver", AckScope: "central", SpoolStateReported: proto.Bool(true), Delivery: counters}}}, nil)
	counters.Epoch = "reused"
	counters.AcknowledgedPacketProducts = 999
	view.GetDistributedStats()
	rendered := ansi.Strip(view.renderHunterRawCustody())
	for _, want := range []string{"Producer session: producer", "Destination: receiver", "Receipt scope: central", "Delivery counter epoch: epoch-one", "restored history is not reconstructed", "Batch send attempts: 2; packet-product send attempts: 3", "Repeat batch attempts: 4; repeat packet-product attempts: 5", "Acknowledged batches: 6; acknowledged packet products: 7", "Exact duplicate receipts: batches 8; losses 9", "Loss-only send attempts: 10; acknowledged loss receipts: 11", "Unclassified batch attempts: 12; unclassified packet-product attempts: 18446744073709551615", "saturated counts are lower bounds"} {
		require.Contains(t, rendered, want)
	}
	require.NotContains(t, rendered, "999")
	require.NotContains(t, rendered, "reused")
}

func TestRawDeliveryCountersPreserveUnavailableAndMeasuredZero(t *testing.T) {
	require.Contains(t, renderRawDeliveryCounters(nil), "unavailable")
	invalid := renderRawDeliveryCounters(&management.RawPacketDeliveryCounters{BatchSendAttempts: 999})
	require.Contains(t, invalid, "unavailable (missing epoch)")
	require.NotContains(t, invalid, "999")
	zero := renderRawDeliveryCounters(&management.RawPacketDeliveryCounters{Epoch: "epoch"})
	require.Contains(t, zero, "Batch send attempts: 0; packet-product send attempts: 0")
	require.Contains(t, zero, "Acknowledged batches: 0; acknowledged packet products: 0")
	require.NotContains(t, zero, "overflow")
	bounded := renderRawDeliveryCounters(&management.RawPacketDeliveryCounters{Epoch: "one\n\x1b[31m" + strings.Repeat("epoch", 2000)})
	require.NotContains(t, bounded, "\x1b")
	require.NotContains(t, bounded, "one\n")
	require.Less(t, len(bounded), 2000, "received epoch uses the existing diagnostic presentation bound")
}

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

func TestSenderSpoolLossViewsKeepProductCountsSeparateFromRecordLoss(t *testing.T) {
	h := HunterInfo{ID: "sender", PacketsCaptured: 50, PacketsDropped: 2, RawPackets: &management.RawPacketStatus{
		SpoolStateReported: proto.Bool(true), Dropped: 991,
		SpoolLosses: &management.RawPacketSpoolLossCounters{
			Version: 1, CounterEpoch: "store\nepoch", UnmeasuredRecords: 7, ExhaustedPacketProducts: 2,
			ExpiredPacketProducts: 3, PurgedPacketProducts: math.MaxUint64, PurgedSaturated: true,
		},
	}}
	stats := NewStatisticsView()
	stats.UpdateDistributedStats([]HunterInfo{h}, nil)
	nodes := NewNodesView()
	nodes.SetSize(170, 140)
	nodes.SetHunters([]HunterInfo{h})
	nodes.selectedIndex = 0
	h.RawPackets.SpoolLosses.ExpiredPacketProducts = 875
	require.EqualValues(t, 2, stats.GetDistributedStats().TotalPacketsDropped)
	nodes.PreparePresentation()
	for _, display := range []string{stats.renderHunterRawCustody(), ansi.Strip(nodes.View())} {
		for _, text := range []string{
			"Sender spool loss counter epoch: store epoch", "Spool records discarded with unknown packet count: 7",
			"Oversized packet products: 0", "Capacity-exhausted packet products: 2", "Expired packet products: 3",
			"Purged packet products: at least 18446744073709551615",
		} {
			require.Contains(t, display, text)
		}
		require.NotContains(t, display, "991", "record loss cannot supply missing packet cardinality")
		require.NotContains(t, display, "875", "views must own the original snapshot")
	}
	for _, losses := range []*management.RawPacketSpoolLossCounters{
		nil, {Version: 2, CounterEpoch: "future", PurgedPacketProducts: 9}, {Version: 1, PurgedPacketProducts: 9},
	} {
		h.RawPackets.SpoolLosses = losses
		require.Equal(t, []string{"Sender spool loss counters: unavailable"}, rawSpoolLossLines(h.RawPackets))
	}
}
