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
	require.NotContains(t, rendered, "Stage counters: unavailable")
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
	require.NotContains(t, rendered, "Source availability: unknown")
	require.Contains(t, rendered, "Counter saturation: unknown", "a reported snapshot need not support the additive counter metadata")
	require.NotContains(t, rendered, "Stage counters: unavailable")
	require.Contains(t, rendered, "Capture: 999")
	source.StatsUnavailable = true
	view.UpdateDistributedStats([]HunterInfo{source}, nil)
	view.GetDistributedStats()
	rendered = ansi.Strip(view.renderHunterStageLosses())
	require.Contains(t, rendered, "Stage counters: unavailable")
	require.NotContains(t, rendered, "999", "a source flag cannot supply a missing stats object")
}

func TestRetirementDisplayPreservesAvailabilityAndPacketTotals(t *testing.T) {
	reported, unreported := true, false
	current := HunterInfo{ID: "current", SourceStatsReported: &reported, PacketsCaptured: 20, PacketsDropped: 7, RetirementDiscards: 7, RetirementDiscardsKnown: true, ShutdownDiscardedPacketProductsKnown: true, ManagerRetirementDiscardedPacketProducts: 3, ManagerRetirementDiscardedPacketProductsKnown: true, ForwardingRepresentationRefusedPacketProducts: 6, ForwardingRepresentationRefusedPacketProductsKnown: true, BestEffortNoStreamPacketProductsKnown: true, BestEffortEncodingErrorPacketProductsKnown: true, BestEffortEncodingErrorPacketProducts: 5}
	current.BestEffortDiskWriteFailedPacketProductsKnown = true
	current.BestEffortDiskCapacityRefusedPacketProductsKnown = true
	current.DnsAnalysisLostOriginalRecordsKnown = true
	current.PacketAnalysisLostOriginalRecordsKnown = true
	current.BestEffortDiskReplayDiscardedPacketProductsKnown = true
	current.BestEffortDiskReplayDiscardedUnknownRecordsKnown = true
	current.BestEffortDiskReplayDiscardedUnknownRecords = 3
	current.BestEffortDiskShutdownDiscardedUnknownRecordsKnown = true
	current.BestEffortDiskRetirementDiscardedUnknownRecordsKnown = true
	current.BestEffortDiskRetirementDiscardedUnknownRecords = 5
	view := NewStatisticsView()
	for _, tc := range []struct {
		name    string
		hunters []HunterInfo
		summary string
	}{
		{"no sources", nil, "N/A"},
		{"legacy", []HunterInfo{{ID: "legacy"}}, "N/A"},
		{"reported zero", []HunterInfo{{ID: "zero", RetirementDiscardsKnown: true}}, "0"},
		{"current", []HunterInfo{current}, "7"},
		{"mixed", []HunterInfo{current, {ID: "legacy"}}, "7 (partial; 1/2 sources reported)"},
		{"no stats", []HunterInfo{{ID: "unreported", RetirementDiscards: 99, RetirementDiscardsKnown: true, SourceStatsReported: &unreported}}, "N/A"},
		{"missing stats", []HunterInfo{{ID: "absent", RetirementDiscards: 99, RetirementDiscardsKnown: true, StatsUnavailable: true}}, "N/A"},
		{"wide", []HunterInfo{{ID: "wide", RetirementDiscards: math.MaxUint64, RetirementDiscardsKnown: true}}, "18446744073709551615"},
		{"saturated", []HunterInfo{{ID: "saturated", CountersSaturated: &reported, RetirementDiscards: 4, RetirementDiscardsKnown: true}}, "4 (lower bound)"},
		{"saturated subset", []HunterInfo{{ID: "saturated", CountersSaturated: &reported, RetirementDiscards: 4, RetirementDiscardsKnown: true}, {ID: "legacy"}}, "4 (lower bound) (partial; 1/2 sources reported)"},
		{"other counter saturated", []HunterInfo{current, {ID: "legacy", CountersSaturated: &reported}}, "7 (partial; 1/2 sources reported)"},
		{"overflow", []HunterInfo{{ID: "wide", RetirementDiscards: math.MaxUint64, RetirementDiscardsKnown: true}, current}, "N/A (sum exceeds uint64)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view.UpdateDistributedStats(tc.hunters, nil)
			view.GetDistributedStats()
			require.Equal(t, tc.summary, view.retirementDiscardSummary())
		})
	}
	view.UpdateDistributedStats([]HunterInfo{current}, nil)
	stats := view.GetDistributedStats()
	require.EqualValues(t, 7, stats.TotalPacketsDropped, "retirement is already included in the compatible aggregate")
	require.InDelta(t, 35, stats.OverallDropRate, 1e-12)
	require.Contains(t, ansi.Strip(view.renderDistributedSubView()), "Retirement discards: 7")
	require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "Retirement discards (packet envelopes): 7")
	require.Contains(t, view.renderHunterStageLosses(), "Shutdown discarded packet products: 0")
	require.Contains(t, view.renderHunterStageLosses(), "Manager-retirement discarded packet products: 3")
	require.Contains(t, view.renderHunterStageLosses(), "Peer representation refused packet products: 6")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort discards without a stream (packet products): 0")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort encoding or validation discards (packet products): 5")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk write failures (packet products): 0")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk capacity refusals (packet products): 0")
	require.Contains(t, view.renderHunterStageLosses(), "DNS packet analysis lost originals (records): 0")
	require.Contains(t, view.renderHunterStageLosses(), "HTTP/email/TLS packet analysis lost originals (records): 0")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk replay discarded packet products: 0")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk replay discarded records with unknown packet counts: 3")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk shutdown discarded records with unknown packet counts: 0")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk route retirement discarded records with unknown packet counts: 5")
	nodes := NewNodesView()
	nodes.SetSize(160, 100)
	nodes.SetHunters([]HunterInfo{current})
	nodes.selectedIndex = 0
	nodes.PreparePresentation()
	require.Contains(t, ansi.Strip(nodes.View()), "Shutdown discarded packet products: 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Manager-retirement discarded packet products: 3")
	require.Contains(t, ansi.Strip(nodes.View()), "Peer representation refused packet products: 6")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort discards without a stream (packet products): 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort encoding or validation discards (packet products): 5")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk write failures (packet products): 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk capacity refusals (packet products): 0")
	require.Contains(t, ansi.Strip(nodes.View()), "DNS packet analysis lost originals (records): 0")
	require.Contains(t, ansi.Strip(nodes.View()), "HTTP/email/TLS packet analysis lost originals (records): 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk replay discarded packet products: 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk replay discarded records with unknown packet counts: 3")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk shutdown discarded records with unknown packet counts: 0")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk route retirement discarded records with unknown packet counts: 5")
	current.SourceStatsReported = &unreported
	nodes.SetHunters([]HunterInfo{current})
	nodes.PreparePresentation()
	require.Contains(t, ansi.Strip(nodes.View()), "Manager-retirement discarded packet products: unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Peer representation refused packet products: unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort discards without a stream (packet products): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort encoding or validation discards (packet products): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk write failures (packet products): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk capacity refusals (packet products): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "DNS packet analysis lost originals (records): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "HTTP/email/TLS packet analysis lost originals (records): unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk replay discarded packet products: unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk replay discarded records with unknown packet counts: unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk shutdown discarded records with unknown packet counts: unavailable")
	require.Contains(t, ansi.Strip(nodes.View()), "Best-effort disk route retirement discarded records with unknown packet counts: unavailable")
	view.UpdateDistributedStats([]HunterInfo{{ID: "legacy", SourceStatsReported: &reported}}, nil)
	view.GetDistributedStats()
	require.Contains(t, view.renderHunterStageLosses(), "Shutdown discarded packet products: unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Manager-retirement discarded packet products: unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Peer representation refused packet products: unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort discards without a stream (packet products): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort encoding or validation discards (packet products): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk write failures (packet products): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk capacity refusals (packet products): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "DNS packet analysis lost originals (records): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "HTTP/email/TLS packet analysis lost originals (records): unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk replay discarded packet products: unavailable")
	require.Contains(t, view.renderHunterStageLosses(), "Best-effort disk replay discarded records with unknown packet counts: unavailable")
	require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "Retirement discards (packet envelopes): unavailable")
}

func TestBatchQueueRefusalDisplayPreservesAvailabilityAndPacketTotals(t *testing.T) {
	view := NewStatisticsView()
	for _, tc := range []struct {
		known   bool
		count   uint64
		display string
	}{
		{false, 99, "unavailable"}, {true, 0, "0"}, {true, math.MaxUint64, "18446744073709551615"},
	} {
		view.UpdateDistributedStats([]HunterInfo{{ID: "edge", PacketsCaptured: 20, PacketsDropped: 7, BatchQueueRefusedPacketProducts: tc.count, BatchQueueRefusedPacketProductsKnown: tc.known}}, nil)
		stats := view.GetDistributedStats()
		require.EqualValues(t, 7, stats.TotalPacketsDropped, "the queue count is already included in the legacy aggregate")
		require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "Batch queue refusals (packet products): "+tc.display)
	}
}

func TestCaptureQueueRetirementDisplayPreservesAvailabilityAndPacketTotals(t *testing.T) {
	view := NewStatisticsView()
	for _, tc := range []struct {
		known   bool
		count   uint64
		display string
	}{
		{false, 99, "unavailable"}, {true, 0, "0"}, {true, math.MaxUint64, "18446744073709551615"},
	} {
		view.UpdateDistributedStats([]HunterInfo{{ID: "edge", PacketsCaptured: 20, PacketsDropped: 7, CaptureQueueRetiredPacketProducts: tc.count, CaptureQueueRetiredPacketProductsKnown: tc.known}}, nil)
		stats := view.GetDistributedStats()
		require.EqualValues(t, 7, stats.TotalPacketsDropped, "independent queue retirement units do not change legacy aggregate")
		require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "Capture queue retirement (packet products): "+tc.display)
	}
}

func TestRetirementSummaryUsesOneSnapshotPerSourceLifetime(t *testing.T) {
	sameLifetime := []HunterInfo{
		{ID: "edge", ProcessorAddr: "old", CounterEpoch: "edge-run", RetirementDiscards: 4, RetirementDiscardsKnown: true},
		{ID: "edge", ProcessorAddr: "active", CounterEpoch: "edge-run", RetirementDiscards: 7, RetirementDiscardsKnown: true},
		{ID: "other", ProcessorAddr: "active", CounterEpoch: "other-run", RetirementDiscards: 2, RetirementDiscardsKnown: true},
	}
	for _, tc := range []struct {
		name   string
		modify func([]HunterInfo)
		want   string
	}{
		{"same lifetime", nil, "9"},
		{"different lifetimes", func(h []HunterInfo) { h[0].CounterEpoch = "previous-run" }, "2 (partial; 1/2 sources reported)"},
		{"unknown lifetime", func(h []HunterInfo) { h[0].CounterEpoch = "" }, "2 (partial; 1/2 sources reported)"},
		{"unavailable duplicate", func(h []HunterInfo) { h[0].StatsUnavailable = true }, "9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hunters := append([]HunterInfo(nil), sameLifetime...)
			if tc.modify != nil {
				tc.modify(hunters)
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats(hunters, nil)
			require.Len(t, view.GetDistributedStats().HunterContributions, 3)
			require.Equal(t, tc.want, view.retirementDiscardSummary())
			require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "edge [active]")
			require.Contains(t, ansi.Strip(view.renderHunterStageLosses()), "edge [old]")
		})
	}
}
