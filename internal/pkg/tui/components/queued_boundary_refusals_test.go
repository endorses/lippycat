//go:build tui || all

package components

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestQueuedBoundaryRefusalActualViewsAndIndependentRates(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		want := "unavailable"
		h := HunterInfo{ID: "edge", ProcessorAddr: "receiver", CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7, SendErrorPacketProducts: 3, SendErrorPacketProductsKnown: true}
		if count != nil {
			want = fmt.Sprint(*count)
			h.QueuedBoundaryRefusedPacketProducts, h.QueuedBoundaryRefusedPacketProductsKnown = *count, true
			h.PrequeueBoundaryRefusedPacketProducts, h.PrequeueBoundaryRefusedPacketProductsKnown = *count, true
			h.NativeAnalysisLostOriginalRecords, h.NativeAnalysisLostOriginalRecordsKnown = *count, true
			h.NativeOriginalConversionFailedAttempts, h.NativeOriginalConversionFailedAttemptsKnown = *count, true
			h.NativeSIPMetadataRetentionRefusedPacketProducts, h.NativeSIPMetadataRetentionRefusedPacketProductsKnown = *count, true
			h.ApplicationFilterRejectedPacketProducts, h.ApplicationFilterRejectedPacketProductsKnown = *count, true
			h.CaptureQueueDestinationRefusedPacketProducts, h.CaptureQueueDestinationRefusedPacketProductsKnown = *count, true
			h.CaptureQueueShutdownRefusedPacketProducts, h.CaptureQueueShutdownRefusedPacketProductsKnown = *count, true
		}
		for _, mode := range []string{"table", "graph"} {
			n := NewNodesView()
			n.SetSize(180, 80)
			n.SetProcessors([]ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{h}}})
			n.viewMode, n.selectedIndex, n.selectedProcessorAddr = mode, 0, ""
			n.PreparePresentation()
			require.Contains(t, ansi.Strip(n.View()), "Queued-boundary refused packet products: "+want)
			require.Contains(t, ansi.Strip(n.View()), "Prequeue boundary refused packet products: "+want)
			require.Contains(t, ansi.Strip(n.View()), "Native analysis lost original records: "+want)
			require.Contains(t, ansi.Strip(n.View()), "Native original conversion failures (attempts): "+want)
			require.Contains(t, ansi.Strip(n.View()), "Native SIP metadata retention refusals (packet products): "+want)
			require.Contains(t, ansi.Strip(n.View()), "Application-filter exclusions (input products): "+want)
			require.Contains(t, ansi.Strip(n.View()), "Dequeued packet products refused by destination policy: "+want)
			require.Contains(t, ansi.Strip(n.View()), "Dequeued packet products refused by shutdown: "+want)
			require.Contains(t, ansi.Strip(n.View()), "outside ordinary selection revalidation")
			require.Contains(t, ansi.Strip(n.View()), "not unique packet loss or custody")
		}
		s := NewStatisticsView()
		s.SetSize(180, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Queued-boundary refused packet products: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Prequeue boundary refused packet products: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Native analysis lost original records: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Native original conversion failures (attempts): "+want)
		require.Contains(t, ansi.Strip(s.View()), "Native SIP metadata retention refusals (packet products): "+want)
		require.Contains(t, ansi.Strip(s.View()), "Application-filter exclusions (input products): "+want)
		require.Contains(t, ansi.Strip(s.View()), "Dequeued packet products refused by destination policy: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Dequeued packet products refused by shutdown: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Queued validation refusals outside ordinary selection revalidation.")
		require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
		require.InDelta(t, 35, s.GetDistributedStats().OverallDropRate, 1e-12)
		require.EqualValues(t, 3, s.GetDistributedStats().HunterContributions[0].SendErrorPacketProducts)
		h.CountersSaturated = proto.Bool(true)
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "values are lower bounds")
		require.False(t, s.GetDistributedStats().OverallDropRateAvailable, "only the existing source overflow marker affects ratio availability")
	}
}

func TestQueuedBoundaryRefusalReceiverReportsRemainIndependent(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		r := receiverReportFixture()
		r.Reports[0].Stats.QueuedBoundaryRefusedPacketProducts = count
		r.Reports[0].Stats.CaptureQueueDestinationRefusedPacketProducts = count
		r.Reports[0].Stats.CaptureQueueShutdownRefusedPacketProducts = count
		r.Reports[0].Stats.PrequeueBoundaryRefusedPacketProducts = count
		r.Reports[0].Stats.NativeAnalysisLostOriginalRecords = count
		r.Reports[0].Stats.NativeSipMetadataRetentionRefusedPacketProducts = count
		r.Reports[0].Stats.ApplicationFilterRejectedPacketProducts = count
		want := "unavailable"
		if count != nil {
			want = fmt.Sprint(*count)
		}
		s := NewStatisticsView()
		s.SetSize(200, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "heartbeat", QueuedBoundaryRefusedPacketProducts: 11, QueuedBoundaryRefusedPacketProductsKnown: true, NativeAnalysisLostOriginalRecords: 12, NativeAnalysisLostOriginalRecordsKnown: true, CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n := NewNodesView()
		n.SetSize(200, 80)
		n.SetProcessors([]ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n.selectedProcessorAddr = "receiver"
		if count != nil {
			*count = 19
		}
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Queued-boundary refused packet products: 11")
		require.Contains(t, ansi.Strip(s.View()), "Native analysis lost original records: 12")
		s.viewport.GotoBottom()
		require.Contains(t, ansi.Strip(s.View()), "Queued-boundary refused packet products: "+want+" (queued validation outside ordinary selection revalidation; nonadditive legacy dropped subset)")
		require.Contains(t, ansi.Strip(s.View()), "nonadditive legacy dropped subset")
		require.Contains(t, ansi.Strip(s.View()), "Native analysis lost original records: "+want+" (included in legacy drops)")
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Queued-boundary refused packet products: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Dequeued packet products refused by destination policy: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Dequeued packet products refused by shutdown: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Prequeue boundary refused packet products: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Native analysis lost original records: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Native SIP metadata retention refusals (packet products): "+want)
		require.Contains(t, ansi.Strip(n.View()), "Application-filter exclusions (input products): "+want)
		require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
		require.EqualValues(t, 11, s.GetDistributedStats().HunterContributions[0].QueuedBoundaryRefusedPacketProducts)
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		s.PreparePresentation(true)
		s.viewport.GotoTop()
		require.Contains(t, ansi.Strip(s.View()), "Queued-boundary refused packet products:")
		require.Empty(t, s.GetDistributedStats().HunterContributions)
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	}
}

func TestQueuedBoundaryRefusalNodesBoundedAndUnavailable(t *testing.T) {
	for _, width := range []int{20, 40, 160} {
		n := NewNodesView()
		n.SetSize(width, 5)
		n.SetHunters([]HunterInfo{{ID: "edge", QueuedBoundaryRefusedPacketProductsKnown: true}})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderQueuedBoundaryRefusals(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	n := NewNodesView()
	n.SetSize(180, 80)
	for _, h := range []HunterInfo{
		{ID: "edge", QueuedBoundaryRefusedPacketProducts: 11, QueuedBoundaryRefusedPacketProductsKnown: true, SourceStatsReported: proto.Bool(false)},
		{ID: "edge", QueuedBoundaryRefusedPacketProducts: 11, QueuedBoundaryRefusedPacketProductsKnown: true, StatsUnavailable: true},
		{ID: "edge", CounterEpoch: "native-tap"},
	} {
		n.SetHunters([]HunterInfo{h})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Queued-boundary refused packet products: unavailable")
	}
}
