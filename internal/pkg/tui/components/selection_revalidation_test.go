//go:build tui || all

package components

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSelectionRevalidationPerSourceActualViewsAndTotals(t *testing.T) {
	for _, state := range []string{"unavailable", "zero", "value"} {
		t.Run(state, func(t *testing.T) {
			h := HunterInfo{ID: "edge", ProcessorAddr: "processor", PacketsCaptured: 20, PacketsDropped: 7, CounterEpoch: "source-a", CountersSaturated: proto.Bool(true)}
			display := "unavailable"
			if state != "unavailable" {
				h.SelectionRevalidationRejectedPacketProductsKnown = true
				display = "0"
			}
			if state == "value" {
				h.SelectionRevalidationRejectedPacketProducts = math.MaxUint64
				display = fmt.Sprint(uint64(math.MaxUint64))
			}
			n := NewNodesView()
			n.SetSize(160, 30)
			n.SetProcessors([]ProcessorInfo{{Address: "processor", Hunters: []HunterInfo{h}}})
			n.selectedIndex = 0
			n.selectedProcessorAddr = ""
			n.PreparePresentation()
			output := ansi.Strip(n.View())
			require.Contains(t, output, "Selection-revalidation rejected packet products: "+display)
			require.Contains(t, output, "Nonadditive subset of legacy post-capture dropped packet products")
			require.Contains(t, output, "Source counter epoch: source-a")
			s := NewStatisticsView()
			s.SetSize(160, 80)
			s.SetSubView(SubViewDistributed)
			s.UpdateDistributedStats([]HunterInfo{h}, []ProcessorInfo{{Address: "processor"}})
			s.PreparePresentation(true)
			output = ansi.Strip(s.View())
			require.Contains(t, output, "Selection-revalidation rejected packet products: "+display)
			require.Contains(t, output, "Nonadditive subset")
			require.NotContains(t, output, "No statistics available yet")
			require.Nil(t, s.stats)
			require.EqualValues(t, 7, s.GetDistributedStats().TotalPacketsDropped)
			require.False(t, s.GetDistributedStats().OverallDropRateAvailable, "existing saturation disables ratios independently of the subset")
			h.CountersSaturated = proto.Bool(false)
			s.UpdateDistributedStats([]HunterInfo{h}, nil)
			s.PreparePresentation(true)
			require.InDelta(t, 35, s.GetDistributedStats().OverallDropRate, 1e-12)
			// A later legacy source snapshot cannot inherit availability or old epoch.
			h.CounterEpoch = "source-b"
			h.SelectionRevalidationRejectedPacketProductsKnown = false
			h.SelectionRevalidationRejectedPacketProducts = 0
			s.UpdateDistributedStats([]HunterInfo{h}, nil)
			s.PreparePresentation(true)
			require.Contains(t, ansi.Strip(s.View()), "Selection-revalidation rejected packet products: unavailable")
			require.Contains(t, ansi.Strip(s.View()), "Counter lifetime: source-b")
		})
	}
}

func TestSelectionRevalidationReceiverReportActualZeroLocalView(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		report := receiverReportFixture()
		report.Reports[0].Stats.SelectionRevalidationRejectedPacketProducts = count
		s := NewStatisticsView()
		s.SetSize(180, 60)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "processor", PacketBatchReports: report}})
		if count != nil {
			*count += 1
		} // Retained presentation must own the earlier scalar.
		s.PreparePresentation(true)
		want := "unavailable"
		if count != nil {
			want = fmt.Sprint(*count - 1)
		}
		text := ansi.Strip(s.View())
		require.Contains(t, text, "Selection-revalidation rejected packet products: "+want+" (nonadditive legacy dropped subset)")
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
		require.Nil(t, s.stats)
	}
}

func TestSelectionRevalidationNodesNarrowViewRemainsBounded(t *testing.T) {
	for _, width := range []int{20, 40} {
		n := NewNodesView()
		n.SetSize(width, 5)
		n.SetHunters([]HunterInfo{{ID: "edge", SelectionRevalidationRejectedPacketProductsKnown: true}})
		n.selectedIndex = 0
		n.selectedProcessorAddr = ""
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderSelectionRevalidation(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	// Scalar snapshot ownership remains independent of nested source saturation.
	h := []HunterInfo{{CounterEpoch: "source", SelectionRevalidationRejectedPacketProducts: 7, SelectionRevalidationRejectedPacketProductsKnown: true, CountersSaturated: proto.Bool(true)}}
	cloned := types.CloneHunterTelemetrySnapshots(h)
	*h[0].CountersSaturated = false
	h[0].SelectionRevalidationRejectedPacketProducts = 99
	require.True(t, *cloned[0].CountersSaturated)
	require.EqualValues(t, 7, cloned[0].SelectionRevalidationRejectedPacketProducts)
}
