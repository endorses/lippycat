//go:build tui || all

package components

import (
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"math"
	"strings"
	"testing"
)

func TestRawDestinationRefusalAndBestEffortHandoffViewsKeepTotalsIndependent(t *testing.T) {
	for _, value := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		h := HunterInfo{ID: "edge", CounterEpoch: "run", PacketsCaptured: 20, PacketsDropped: 2, PacketsForwarded: 9}
		want := "unavailable"
		if value != nil {
			h.BestEffortHandedOffPacketProductsKnown = true
			h.BestEffortHandedOffPacketProducts = *value
			h.RawDestinationRefusedPacketProductsKnown = true
			h.RawDestinationRefusedPacketProducts = *value
			h.SelectedPacketProductsKnown = true
			h.SelectedPacketProducts = *value
			want = fmt.Sprint(*value)
		}
		s := NewStatisticsView()
		s.SetSize(200, 100)
		s.SetSubView(SubViewDistributed)
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Best-effort handed-off packet products: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Raw destination refused packet products: "+want)
		require.Contains(t, ansi.Strip(s.View()), "Selected packet products: "+want)
		require.EqualValues(t, 2, s.GetDistributedStats().TotalPacketsDropped)
		require.EqualValues(t, 9, s.GetDistributedStats().TotalPacketsForwarded)
		require.Equal(t, 10.0, s.GetDistributedStats().OverallDropRate)
		n := NewNodesView()
		n.SetSize(200, 100)
		n.SetHunters([]HunterInfo{h})
		n.selectedIndex = 0
		n.PreparePresentation()
		require.Contains(t, ansi.Strip(n.View()), "Best-effort handed-off packet products: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Raw destination refused packet products: "+want)
		require.Contains(t, ansi.Strip(n.View()), "Selected packet products: "+want)
		h.BestEffortHandedOffPacketProductsKnown = false
		h.RawDestinationRefusedPacketProductsKnown = false
		h.SelectedPacketProductsKnown = false
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		require.Contains(t, ansi.Strip(s.View()), "Best-effort handed-off packet products: unavailable")
		require.Contains(t, ansi.Strip(s.View()), "Raw destination refused packet products: unavailable")
		require.Contains(t, ansi.Strip(s.View()), "Selected packet products: unavailable")
		n.SetSize(20, 5)
		n.PreparePresentation()
		require.LessOrEqual(t, len(strings.Split(n.View(), "\n")), 5)
	}
}

func TestDistributedStageCountsDoNotWrapOrBecomeNegative(t *testing.T) {
	h := HunterInfo{ID: "edge", MemoryRSSBytes: math.MaxUint64, MemoryLimitBytes: math.MaxUint64, PacketsCaptured: math.MaxUint64, PacketsDropped: math.MaxUint64, CaptureBufferRegularDrops: math.MaxUint64, CaptureBufferSIPDrops: math.MaxUint64, BatchChannelDrops: math.MaxUint64, CaptureBufferSIPDemotions: math.MaxUint64, CaptureBufferRegularLen: math.MaxUint64, CaptureBufferRegularCapacity: math.MaxUint64, CaptureBufferSIPLen: math.MaxUint64, CaptureBufferSIPCapacity: math.MaxUint64, CaptureBufferOutputLen: math.MaxUint64, CaptureBufferOutputCapacity: math.MaxUint64}
	s := NewStatisticsView()
	s.UpdateDistributedStats([]HunterInfo{h}, nil)
	s.GetDistributedStats()
	view := ansi.Strip(s.renderDistributedSubView())
	require.Contains(t, view, "18446744073709551615 demotions (not loss)")
	require.NotContains(t, view, "-1")
	require.Contains(t, view, "18446744073709551615 B")
	second := h
	second.ID = "second"
	s.UpdateDistributedStats([]HunterInfo{h, second}, []ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{h, second}}})
	s.GetDistributedStats()
	view = ansi.Strip(s.renderDistributedSubView())
	require.Contains(t, view, "unavailable (aggregate overflow) demotions (not loss)")
	require.Contains(t, view, "Legacy processing/delivery: unavailable (aggregate overflow)")
	require.Contains(t, view, "regular unavailable (aggregate overflow)")
	require.False(t, s.GetDistributedStats().SIPDemotionsAvailable)
	require.False(t, s.GetDistributedStats().MemoryTotalsAvailable)
	require.False(t, s.GetDistributedStats().ProcessorSummaries[0].PacketTotalsAvailable)
	require.False(t, s.GetDistributedStats().ProcessorSummaries[0].MemoryTotalsAvailable)
	require.Zero(t, s.GetDistributedStats().FleetMemoryPercent)
}
