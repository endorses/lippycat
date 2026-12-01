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

func TestProcessorCounterQualifiersPresenceAndIndependentSaturation(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "saturated"} {
		var work *management.PacketWorkCounters
		var receipt *management.PacketReceiptCounters
		if state != "absent" {
			work = &management.PacketWorkCounters{Version: 1, CounterEpoch: "work"}
			receipt = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
		}
		if state == "empty" {
			work.CounterEpoch = ""
			receipt.CounterEpoch = ""
		}
		if state == "future" {
			work.Version = 99
			receipt.Version = 99
		}
		if state == "maximum" || state == "saturated" {
			work.ProcessedPacketProducts = math.MaxUint64
			work.UpstreamHandedOffPacketProducts = math.MaxUint64
			receipt.AcceptedPacketProducts = math.MaxUint64
		}
		if state == "saturated" {
			work.ProcessedSaturated = true
			receipt.CountersSaturated = true
		}
		w, r := strings.Join(processorWorkLines(work), "\n"), strings.Join(packetReceiptLines(receipt), "\n")
		if state == "absent" || state == "empty" || state == "future" {
			require.Contains(t, w, "unavailable")
			require.Contains(t, r, "unavailable")
			continue
		}
		require.Contains(t, w, "Processor packet work epoch: work")
		require.Contains(t, r, "Packet receipt registration epoch: registration")
		require.Contains(t, w, "handoff is not downstream custody")
		require.Contains(t, r, "not source capture counts or network contact")
		if state == "zero" {
			require.Contains(t, w, "Processed packet products: 0")
			require.Contains(t, r, "Accepted packet products: 0")
		}
		if state == "maximum" {
			require.Contains(t, w, "Processed packet products: 18446744073709551615")
			require.NotContains(t, w, "at least")
			require.NotContains(t, r, "at least")
		}
		if state == "saturated" {
			require.Contains(t, w, "Processed packet products: at least 18446744073709551615")
			require.Contains(t, w, "Upstream handed-off packet products: 18446744073709551615")
			require.Contains(t, r, "Accepted packet products: at least")
		}
	}
}

func TestTerminalReceiverCounterDisplayPresenceAndSaturation(t *testing.T) {
	for _, report := range []*management.RawPacketReceiverCounters{
		nil, {Version: 1}, {Version: 2, CounterEpoch: "newer"},
	} {
		require.Equal(t, []string{"Terminal packet custody counters: unavailable"}, rawPacketReceiverLines(report))
	}

	report := &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "terminal\nowner", DuplicatesSaturated: true, DuplicatePacketProducts: math.MaxUint64}
	lines := strings.Join(rawPacketReceiverLines(report), "\n")
	require.Contains(t, lines, "Terminal packet custody epoch: terminal owner")
	require.Contains(t, lines, "Committed packet products: unavailable")
	require.Contains(t, lines, "Checkpointed packet products: 0")
	require.Contains(t, lines, "Duplicate packet products: at least 18446744073709551615")
	require.Contains(t, lines, "Late packet observations: 0")

	report.CommittedPacketProducts = proto.Uint64(0)
	require.Contains(t, rawPacketReceiverLines(report), "Committed packet products: 0 (saturation unknown)")
	report.CommittedSaturated = proto.Bool(false)
	require.Contains(t, rawPacketReceiverLines(report), "Committed packet products: 0")
	report.CommittedPacketProducts = proto.Uint64(math.MaxUint64)
	report.CommittedSaturated = proto.Bool(true)
	require.Contains(t, rawPacketReceiverLines(report), "Committed packet products: at least 18446744073709551615")
}

func TestTerminalReceiverCountersVisibleWithoutHuntersAndDoNotChangeFleetTotals(t *testing.T) {
	report := &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "terminal", CommittedPacketProducts: proto.Uint64(19), CommittedSaturated: proto.Bool(false)}
	processors := []ProcessorInfo{{Address: "receiver", RawPacketReceiver: report}}
	nodes := NewNodesView()
	nodes.SetSize(160, 30)
	nodes.SetProcessors(processors)
	nodes.selectedProcessorAddr = "receiver"

	stats := NewStatisticsView()
	stats.SetSize(180, 80)
	stats.SetSubView(SubViewDistributed)
	stats.UpdateDistributedStats(nil, processors)
	report.CounterEpoch = "mutated"
	*report.CommittedPacketProducts = 999
	nodes.PreparePresentation()
	stats.PreparePresentation(true)
	require.True(t, stats.HasDistributedData())
	for _, view := range []string{nodes.View(), stats.View()} {
		display := ansi.Strip(view)
		require.Contains(t, display, "Terminal packet custody epoch: terminal")
		require.Contains(t, display, "Committed packet products: 19")
		require.NotContains(t, display, "Committed packet products: 999")
	}
	require.Zero(t, stats.GetDistributedStats().TotalPacketsCaptured)
	require.Zero(t, stats.GetDistributedStats().TotalPacketsDropped)

	processors[0].RawPacketReceiver = nil
	stats.UpdateDistributedStats(nil, processors)
	require.False(t, stats.HasDistributedData())
}

func TestProcessorCountersActualZeroLocalViewsAndEpochReplacement(t *testing.T) {
	for _, receiptOnly := range []bool{false, true} {
		s := NewStatisticsView()
		s.SetSize(180, 80)
		s.SetSubView(SubViewDistributed)
		showCounter := func(label string) string {
			// Per-owner sections can extend beyond the initial viewport. Scroll
			// to the counter, then assert the actual bounded View below.
			for line, text := range strings.Split(s.renderContent(), "\n") {
				if strings.Contains(text, label) {
					s.viewport.SetYOffset(line)
					out := ansi.Strip(s.View())
					require.LessOrEqual(t, strings.Count(out, "\n")+1, 80)
					return out
				}
			}
			t.Fatalf("counter section %q absent", label)
			return ""
		}
		work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor"}
		receipt := &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
		var hunters []HunterInfo
		processors := []ProcessorInfo{{Address: "receiver", PacketWorkCounters: work}}
		if receiptOnly {
			hunters = []HunterInfo{{ID: "edge", PacketReceiptCounters: receipt, StatsUnavailable: true, CounterEpoch: "source"}}
			processors = nil
		}
		s.UpdateDistributedStats(hunters, processors)
		work.CounterEpoch = "mutated"
		receipt.CounterEpoch = "mutated"
		s.PreparePresentation(true)
		label := "Processor packet work epoch:"
		if receiptOnly {
			label = "Packet receipt registration epoch:"
		}
		out := showCounter(label)
		require.NotContains(t, out, "No statistics available yet")
		if receiptOnly {
			require.Contains(t, out, "Packet receipt registration epoch: registration")
			require.Contains(t, out, "Accepted packet products: 0")
		} else {
			require.Contains(t, out, "Processor packet work epoch: processor")
			require.Contains(t, out, "Processed packet products: 0")
		}
		require.Nil(t, s.stats)
		require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
		require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
		if receiptOnly {
			hunters[0].PacketReceiptCounters = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "successor"}
		} else {
			processors[0].PacketWorkCounters = &management.PacketWorkCounters{Version: 1, CounterEpoch: "replacement"}
		}
		s.UpdateDistributedStats(hunters, processors)
		s.PreparePresentation(true)
		out = showCounter(label)
		if receiptOnly {
			require.Contains(t, out, "registration epoch: successor")
			require.NotContains(t, out, "registration epoch: registration")
		} else {
			require.Contains(t, out, "work epoch: replacement")
			require.NotContains(t, out, "work epoch: processor")
		}
	}
}

func TestProcessorCountersNeverAddWorkOrReceiptsToSourceRates(t *testing.T) {
	s := NewStatisticsView()
	s.SetSize(180, 80)
	s.SetSubView(SubViewDistributed)
	work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor", ProcessedPacketProducts: math.MaxUint64, ProcessedSaturated: true}
	h := HunterInfo{ID: "edge", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7, PacketReceiptCounters: &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration", AcceptedPacketProducts: math.MaxUint64, CountersSaturated: true}}
	for i := 0; i < 3; i++ {
		s.UpdateDistributedStats([]HunterInfo{h}, []ProcessorInfo{{Address: "receiver", PacketWorkCounters: work}})
		s.PreparePresentation(true)
		ds := s.GetDistributedStats()
		require.EqualValues(t, 20, ds.TotalPacketsCaptured)
		require.EqualValues(t, 7, ds.TotalPacketsDropped)
		require.InDelta(t, 35, ds.OverallDropRate, 1e-12)
		require.Equal(t, "source", ds.HunterContributions[0].CounterEpoch)
	}
}

func TestProcessorCountersNodesActualViewportAndDetachedSnapshots(t *testing.T) {
	n := NewNodesView()
	n.SetSize(160, 30)
	work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor"}
	receipt := &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
	n.SetProcessors([]ProcessorInfo{{Address: "receiver", PacketWorkCounters: work, Hunters: []HunterInfo{{ID: "edge", PacketReceiptCounters: receipt}}}})
	work.CounterEpoch = "mutated"
	receipt.CounterEpoch = "mutated"
	n.selectedProcessorAddr = "receiver"
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "Processor packet work epoch: processor")
	n.selectedProcessorAddr = ""
	n.selectedIndex = 0
	n.updateViewportContent()
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "Packet receipt registration epoch: registration")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderProcessorCounters(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
}
