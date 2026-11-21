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

func TestSendErrorActualSourceViewsAndRateIndependence(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		h := HunterInfo{ID: "edge", ProcessorAddr: "receiver", CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7, TransportLosses: 3, SourceStatsReported: proto.Bool(true)}
		want := "unavailable"
		if count != nil {
			h.SendErrorPacketProducts, h.SendErrorPacketProductsKnown = *count, true
			want = fmt.Sprint(*count)
		}
		for _, mode := range []string{"table", "graph"} {
			n := NewNodesView()
			n.SetSize(180, 70)
			n.SetProcessors([]ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{h}}})
			n.viewMode, n.selectedIndex, n.selectedProcessorAddr = mode, 0, ""
			n.PreparePresentation()
			view := ansi.Strip(n.View())
			require.Contains(t, view, "Send-error packet products: "+want)
			require.Contains(t, view, "Uncertain RPC outcomes; nonadditive, not unique packet loss")
			require.Contains(t, view, "Source counter epoch: heartbeat")
		}
		s := NewStatisticsView()
		s.SetSize(180, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Send-error packet products: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Uncertain RPC outcomes; nonadditive, not unique packet loss")
		require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
		require.InDelta(t, 35, s.GetDistributedStats().OverallDropRate, 1e-12)
		require.EqualValues(t, 3, s.GetDistributedStats().HunterContributions[0].TransportLosses)
		require.Nil(t, s.stats)
	}
}

func TestSendErrorReceivedReportsDoNotReplaceHeartbeatOrFleet(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		r := receiverReportFixture()
		r.Reports[0].Stats.SendErrorPacketProducts = count
		want := "unavailable"
		if count != nil {
			want = fmt.Sprint(*count)
		}
		s := NewStatisticsView()
		s.SetSize(200, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "heartbeat", SendErrorPacketProducts: 11, SendErrorPacketProductsKnown: true, CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n := NewNodesView()
		n.SetSize(200, 80)
		n.SetProcessors([]ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n.selectedProcessorAddr = "receiver"
		if count != nil {
			*count = 19
		}
		s.PreparePresentation(true)
		view := ansi.Strip(s.View())
		require.Contains(t, view, "Send-error packet products: 11")
		require.Contains(t, view, "Counter lifetime: heartbeat")
		// Receiver details follow the source diagnostics in the bounded viewport.
		s.viewport.GotoBottom()
		view = ansi.Strip(s.View())
		require.Contains(t, view, "Send-error packet products: "+want+" (uncertain RPC outcomes; nonadditive, not unique packet loss)")
		require.Contains(t, view, "counter epoch: collector")
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Send-error packet products: "+want+" (uncertain RPC outcomes; nonadditive, not unique packet loss)")
		require.EqualValues(t, 11, s.GetDistributedStats().HunterContributions[0].SendErrorPacketProducts)
		require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
		require.InDelta(t, 35, s.GetDistributedStats().OverallDropRate, 1e-12)
		// A report-only receiver still displays the diagnostic without invented
		// local capture counts or a synthetic hunter contribution.
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		s.PreparePresentation(true)
		s.viewport.GotoTop()
		require.Contains(t, ansi.Strip(s.View()), "Send-error packet products:")
		require.Empty(t, s.GetDistributedStats().HunterContributions)
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	}
}

func TestSendErrorNodesUnavailableReplacementAndBoundedView(t *testing.T) {
	for _, width := range []int{20, 40, 160} {
		n := NewNodesView()
		n.SetSize(width, 5)
		h := HunterInfo{ID: "edge", SendErrorPacketProducts: 11, SendErrorPacketProductsKnown: true, CounterEpoch: "old", CountersSaturated: proto.Bool(true)}
		n.SetHunters([]HunterInfo{h})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderSendErrorPacketProducts(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	n := NewNodesView()
	n.SetSize(160, 50)
	for _, h := range []HunterInfo{
		{ID: "edge", SendErrorPacketProducts: 11, SendErrorPacketProductsKnown: true, SourceStatsReported: proto.Bool(false)},
		{ID: "edge", SendErrorPacketProducts: 11, SendErrorPacketProductsKnown: true, StatsUnavailable: true},
		{ID: "edge", CounterEpoch: "native-tap"},
	} {
		n.SetHunters([]HunterInfo{h})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Send-error packet products: unavailable")
	}
}
