//go:build tui || all

package components

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func receiverReportFixture() *management.PacketBatchReportSet {
	measured, zero := true, uint64(0)
	return &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{OwnerEpoch: "owner", Ingress: management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, PeerId: "relay", SourceId: "origin\nunsafe", ProducerSessionId: "session", CaptureEpoch: "capture", BatchSequence: 5, BatchCreatedNs: 1000000000, ReceivedAtNs: 2000000000, Replay: management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, Duplicate: &measured, Stats: &data.BatchStats{TotalCaptured: 100, Dropped: 3, CounterEpoch: "collector", CountersSaturated: &measured, QueueGaugesAvailable: &measured, BufferUsageAvailable: &measured, BatchQueueRefusedPacketProducts: &zero}}}}
}

func TestPacketBatchReportPresentationPresenceUnitsAndAvailability(t *testing.T) {
	require.Contains(t, strings.Join(packetBatchReportLines(nil), "\n"), "unavailable")
	require.Contains(t, strings.Join(packetBatchReportLines(&management.PacketBatchReportSet{Version: 1, ReceiverId: "r"}), "\n"), "No received batch reports")
	require.Contains(t, strings.Join(packetBatchReportLines(&management.PacketBatchReportSet{Version: 99, ReceiverId: "r"}), "\n"), "unavailable")
	report := receiverReportFixture()
	zero := uint64(0)
	report.Reports[0].Stats.RawDestinationRefusedPacketProducts = &zero
	report.Reports[0].Stats.ShutdownDiscardedPacketProducts = &zero
	seven := uint64(7)
	report.Reports[0].Stats.BestEffortNoStreamPacketProducts = &zero
	report.Reports[0].Stats.BestEffortEncodingErrorPacketProducts = &seven
	report.Reports[0].Stats.BestEffortDiskReplayDiscardedUnknownRecords = &seven
	report.Reports[0].Stats.BestEffortDiskShutdownDiscardedUnknownRecords = &zero
	report.Reports[0].Stats.BestEffortDiskWriteFailedPacketProducts = &zero
	report.Reports[0].Stats.BestEffortDiskCapacityRefusedPacketProducts = &zero
	report.Reports[0].Stats.DnsAnalysisLostOriginalRecords = &zero
	report.Reports[0].Stats.PacketAnalysisLostOriginalRecords = &zero
	report.Reports[0].Stats.BestEffortDiskReplayDiscardedPacketProducts = &zero
	report.Reports[0].Stats.ForwardingPayloadRefusedPacketProducts = &zero
	report.Reports[0].Stats.ForwardingMetadataRefusedPacketProducts = &zero
	text := strings.Join(packetBatchReportLines(report), "\n")
	require.Contains(t, text, "Shutdown discarded packet products: 0")
	require.Contains(t, text, "Best-effort discards without a stream (packet products): 0")
	require.Contains(t, text, "Best-effort encoding or validation discards (packet products): 7")
	require.Contains(t, text, "Best-effort disk write failures (packet products): 0")
	require.Contains(t, text, "Best-effort disk capacity refusals (packet products): 0")
	require.Contains(t, text, "DNS packet analysis lost originals (records): 0")
	require.Contains(t, text, "HTTP/email/TLS packet analysis lost originals (records): 0")
	require.Contains(t, text, "Best-effort disk replay discarded packet products: 0")
	require.Contains(t, text, "Forwarding payload capacity refusals (packet products): 0")
	require.Contains(t, text, "Forwarding metadata capacity refusals (packet products): 0")
	require.Contains(t, text, "Best-effort disk replay discarded records with unknown packet counts: 7")
	require.Contains(t, text, "Best-effort disk shutdown discarded records with unknown packet counts: 0")
	require.Contains(t, text, "Best-effort disk route retirement discarded records with unknown packet counts: unavailable")
	require.Contains(t, text, "Manager-retirement discarded packet products: unavailable")
	require.Contains(t, text, "Raw destination refused packet products: 0")
	for _, want := range []string{"Last received batch report", "receiver receiver", "relay peer relay", "Ingress owner epoch: owner", "Source origin unsafe", "Producer session: session", "Capture epoch: capture", "batch sequence 5", "1970-01-01T00:00:01Z", "1970-01-01T00:00:02Z", "historical", "duplicate: true", "counter epoch: collector", "saturated lower-bound counts: true", "Captured packets 100", "legacy dropped aggregate 3", "queue-refused subset 0 (not additive)", "SIP demotions 0 (not loss)", "regular 0/0", "buffer usage: 0%"} {
		require.Contains(t, text, want)
	}
	require.NotContains(t, text, "origin\nunsafe")
	report.Reports[0].Stats.QueueGaugesAvailable = nil
	report.Reports[0].Stats.BufferUsageAvailable = nil
	report.Reports[0].Stats.RawDestinationRefusedPacketProducts = nil
	report.Reports[0].Stats.BestEffortNoStreamPacketProducts = nil
	report.Reports[0].Stats.BestEffortEncodingErrorPacketProducts = nil
	report.Reports[0].Stats.BestEffortDiskReplayDiscardedUnknownRecords = nil
	report.Reports[0].Stats.BestEffortDiskWriteFailedPacketProducts = nil
	report.Reports[0].Stats.BestEffortDiskCapacityRefusedPacketProducts = nil
	report.Reports[0].Stats.DnsAnalysisLostOriginalRecords = nil
	report.Reports[0].Stats.PacketAnalysisLostOriginalRecords = nil
	report.Reports[0].Stats.BestEffortDiskReplayDiscardedPacketProducts = nil
	report.Reports[0].Stats.ForwardingPayloadRefusedPacketProducts = nil
	report.Reports[0].Stats.ForwardingMetadataRefusedPacketProducts = nil
	text = strings.Join(packetBatchReportLines(report), "\n")
	require.Contains(t, text, "Raw destination refused packet products: unavailable")
	require.Contains(t, text, "Best-effort discards without a stream (packet products): unavailable")
	require.Contains(t, text, "Best-effort encoding or validation discards (packet products): unavailable")
	require.Contains(t, text, "Best-effort disk write failures (packet products): unavailable")
	require.Contains(t, text, "Best-effort disk capacity refusals (packet products): unavailable")
	require.Contains(t, text, "DNS packet analysis lost originals (records): unavailable")
	require.Contains(t, text, "HTTP/email/TLS packet analysis lost originals (records): unavailable")
	require.Contains(t, text, "Best-effort disk replay discarded packet products: unavailable")
	require.Contains(t, text, "Forwarding payload capacity refusals (packet products): unavailable")
	require.Contains(t, text, "Forwarding metadata capacity refusals (packet products): unavailable")
	require.Contains(t, text, "Best-effort disk replay discarded records with unknown packet counts: unavailable")
	require.Contains(t, text, "queue gauges: availability unknown")
	require.Contains(t, text, "buffer usage: availability unknown")
	no := false
	report.Reports[0].Stats.QueueGaugesAvailable = &no
	report.Reports[0].Stats.BufferUsageAvailable = &no
	text = strings.Join(packetBatchReportLines(report), "\n")
	require.Contains(t, text, "queue gauges: unavailable")
	require.Contains(t, text, "buffer usage: unavailable")
	report.Reports[0].Stats = nil
	require.Contains(t, strings.Join(packetBatchReportLines(report), "\n"), "Source batch statistics: unavailable")
}

func TestReceiverReportSnapshotsNeverChangeFleetOrHunterHealth(t *testing.T) {
	report := receiverReportFixture()
	processors := []ProcessorInfo{{Address: "receiver:5555", ProcessorID: "receiver", PacketBatchReports: report}}
	n := NewNodesView()
	n.SetSize(180, 30)
	n.SetProcessors(processors)
	n.selectedProcessorAddr = "receiver:5555"
	s := NewStatisticsView()
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", PacketsCaptured: 10, PacketsDropped: 1}}, processors)
	report.Reports[0].Stats.TotalCaptured = 999
	require.Contains(t, n.renderPacketBatchReports(), "Captured packets 100")
	stats := s.GetDistributedStats()
	require.EqualValues(t, 10, stats.TotalPacketsCaptured)
	require.EqualValues(t, 1, stats.TotalPacketsDropped)
	require.Contains(t, s.renderReceiverPacketBatchReports(), "Captured packets 100")
	s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver:5555", PacketBatchReports: &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver"}}})
	s.GetDistributedStats()
	require.Contains(t, s.renderReceiverPacketBatchReports(), "No received batch reports")
	require.NotContains(t, s.renderReceiverPacketBatchReports(), "Captured packets 100")
	n.SetProcessors(nil)
	require.Empty(t, n.renderPacketBatchReports())
}

func TestPacketBatchReportReceiverZeroTimeAndInvalidUsage(t *testing.T) {
	report := receiverReportFixture()
	report.Reports[0].ReceivedAtNs = 0
	report.Reports[0].BatchCreatedNs = 0
	report.Reports[0].Stats.BufferUsage = 999
	text := strings.Join(packetBatchReportLines(report), "\n")
	require.Contains(t, text, "Receiver arrival: 1970-01-01T00:00:00Z")
	require.Contains(t, text, "Sender creation: unavailable")
	require.Contains(t, text, "unavailable (invalid reported percentage)")
	require.NotContains(t, text, "999%")
}

func TestPacketBatchReportNodesUseExistingSmallViewport(t *testing.T) {
	for _, width := range []int{20, 40} {
		n := NewNodesView()
		n.SetSize(width, 5)
		report := receiverReportFixture()
		report.Reports = append(report.Reports, report.Reports[0], report.Reports[0])
		n.SetProcessors([]ProcessorInfo{{Address: "receiver", PacketBatchReports: report}})
		n.selectedProcessorAddr = "receiver"
		n.PreparePresentation()
		require.Greater(t, n.viewport.TotalLineCount(), n.viewport.Height)
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderPacketBatchReports(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
		n.viewport.GotoBottom()
		require.Positive(t, n.viewport.YOffset)
	}
}

func TestPacketBatchReportsActualStatisticsViewWithoutLocalPackets(t *testing.T) {
	for _, subview := range []SubView{SubViewOverview, SubViewDistributed} {
		for _, empty := range []bool{false, true} {
			s := NewStatisticsView()
			s.SetSize(160, 60)
			s.SetSubView(subview)
			report := receiverReportFixture()
			if empty {
				report.Reports = nil
			}
			s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", ProcessorID: "receiver", PacketBatchReports: report}})
			require.True(t, s.HasDistributedData())
			s.PreparePresentation(true)
			rendered := ansi.Strip(s.View())
			require.Contains(t, rendered, "Last received batch report")
			require.NotContains(t, rendered, "No statistics available yet")
			require.NotContains(t, rendered, "No distributed nodes connected")
			if empty {
				require.Contains(t, rendered, "No received batch reports")
			} else {
				require.Contains(t, rendered, "Captured packets 100")
			}
			require.Nil(t, s.stats)
			require.Zero(t, s.GetDistributedStats().TotalHunters)
			require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
			s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver"}})
			s.PreparePresentation(true)
			require.False(t, s.HasDistributedData())
			require.Contains(t, ansi.Strip(s.View()), "No statistics available yet")
		}
	}
}
