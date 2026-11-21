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

func TestObservedCaptureRefusalActualViewsAndIndependentRates(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		want := "unavailable"
		h := HunterInfo{ID: "edge", ProcessorAddr: "receiver", CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7, SendErrorPacketProducts: 3, SendErrorPacketProductsKnown: true}
		if count != nil {
			want = fmt.Sprint(*count)
			h.ObservedCaptureBoundaryRefusedAttempts, h.ObservedCaptureBoundaryRefusedAttemptsKnown = *count, true
		}
		for _, mode := range []string{"table", "graph"} {
			n := NewNodesView()
			n.SetSize(180, 80)
			n.SetProcessors([]ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{h}}})
			n.viewMode, n.selectedIndex, n.selectedProcessorAddr = mode, 0, ""
			n.PreparePresentation()
			require.Contains(t, ansi.Strip(n.View()), "Observed-capture boundary refused attempts: "+want)
			require.Contains(t, ansi.Strip(n.View()), "repeated probes count separately")
			require.Contains(t, ansi.Strip(n.View()), "not packet products or unique packet loss")
		}
		s := NewStatisticsView()
		s.SetSize(180, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Observed-capture boundary refused attempts: "+want)
		require.Contains(t, ansi.Strip(s.View()), "pre-callback lifetime/policy checks; repeated probes count separately")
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

func TestObservedCaptureRefusalReceiverReportsRemainIndependent(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		r := receiverReportFixture()
		r.Reports[0].Stats.ObservedCaptureBoundaryRefusedAttempts = count
		want := "unavailable"
		if count != nil {
			want = fmt.Sprint(*count)
		}
		s := NewStatisticsView()
		s.SetSize(200, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "heartbeat", ObservedCaptureBoundaryRefusedAttempts: 11, ObservedCaptureBoundaryRefusedAttemptsKnown: true, CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n := NewNodesView()
		n.SetSize(200, 80)
		n.SetProcessors([]ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		n.selectedProcessorAddr = "receiver"
		if count != nil {
			*count = 19
		}
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Observed-capture boundary refused attempts: 11")
		s.viewport.GotoBottom()
		require.Contains(t, ansi.Strip(s.View()), "Observed-capture boundary refused attempts: "+want+" (pre-callback lifetime/policy checks; repeated probes count separately)")
		require.Contains(t, ansi.Strip(s.View()), "not packet products or unique packet loss")
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Observed-capture boundary refused attempts: "+want)
		require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
		require.EqualValues(t, 11, s.GetDistributedStats().HunterContributions[0].ObservedCaptureBoundaryRefusedAttempts)
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", PacketBatchReports: r}})
		s.PreparePresentation(true)
		s.viewport.GotoTop()
		require.Contains(t, ansi.Strip(s.View()), "Observed-capture boundary refused attempts:")
		require.Empty(t, s.GetDistributedStats().HunterContributions)
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	}
}

func TestObservedCaptureRefusalNodesBoundedAndUnavailable(t *testing.T) {
	for _, width := range []int{20, 40, 160} {
		n := NewNodesView()
		n.SetSize(width, 5)
		n.SetHunters([]HunterInfo{{ID: "edge", ObservedCaptureBoundaryRefusedAttemptsKnown: true}})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderObservedCaptureRefusals(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	n := NewNodesView()
	n.SetSize(180, 80)
	for _, h := range []HunterInfo{
		{ID: "edge", ObservedCaptureBoundaryRefusedAttempts: 11, ObservedCaptureBoundaryRefusedAttemptsKnown: true, SourceStatsReported: proto.Bool(false)},
		{ID: "edge", ObservedCaptureBoundaryRefusedAttempts: 11, ObservedCaptureBoundaryRefusedAttemptsKnown: true, StatsUnavailable: true},
		{ID: "edge", CounterEpoch: "native-tap"},
	} {
		n.SetHunters([]HunterInfo{h})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Observed-capture boundary refused attempts: unavailable")
	}
}
