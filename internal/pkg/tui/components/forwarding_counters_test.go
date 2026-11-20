//go:build tui || all

package components

import (
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestForwardingCounterPresentationVersionZeroMaximumAndSaturation(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "saturated"} {
		var value *management.ForwardingCounters
		if state != "absent" {
			value = &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding\nunsafe"}
		}
		if state == "empty" {
			value.CounterEpoch = ""
		}
		if state == "future" {
			value.Version = 99
		}
		if state == "maximum" || state == "saturated" {
			value.DroppedBatchAttempts = math.MaxUint64
			value.DroppedPacketProducts = math.MaxUint64
			value.CaptureEventLossObservations = math.MaxUint64
			value.AnalysisEventLossObservations = math.MaxUint64
			value.QueueEventLossObservations = math.MaxUint64
			value.UnsupportedEventLossObservations = math.MaxUint64
			value.TransportEventLossObservations = math.MaxUint64
		}
		if state == "saturated" {
			value.DroppedBatchAttemptsSaturated = true
			value.CaptureEventLossSaturated = true
			value.QueueEventLossSaturated = true
			value.TransportEventLossSaturated = true
		}
		text := strings.Join(forwardingCounterLines(value), "\n")
		if state == "absent" || state == "empty" || state == "future" {
			require.Contains(t, text, "unavailable")
			continue
		}
		require.Contains(t, text, "Forwarding counter epoch: forwarding unsafe")
		require.NotContains(t, text, "forwarding\nunsafe")
		require.Contains(t, text, "not unique losses; do not sum or infer rates/health")
		if state == "zero" {
			require.Contains(t, text, "Dropped batch attempts: 0")
			require.Contains(t, text, "Dropped packet products: 0")
			require.Contains(t, text, "Capture event-loss boundary observations: 0")
		}
		if state == "maximum" {
			require.NotContains(t, text, "at least")
			require.Contains(t, text, "18446744073709551615")
		}
		if state == "saturated" {
			for _, name := range []string{"Dropped batch attempts", "Capture event-loss boundary observations", "Queue event-loss boundary observations", "Transport event-loss boundary observations"} {
				require.Contains(t, text, name+": at least 18446744073709551615")
			}
			for _, name := range []string{"Dropped packet products", "Analysis event-loss boundary observations", "Unsupported event-loss boundary observations"} {
				require.Contains(t, text, name+": 18446744073709551615")
			}
		}
	}
}

func TestForwardingCountersOnlyActualStatisticsViewAndEpochReplacement(t *testing.T) {
	s := NewStatisticsView()
	s.SetSize(180, 60)
	s.SetSubView(SubViewDistributed)
	value := &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding"}
	s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", ForwardingCounters: value}})
	value.CounterEpoch = "mutated"
	require.True(t, s.HasDistributedData())
	s.PreparePresentation(true)
	out := ansi.Strip(s.View())
	require.Contains(t, out, "Forwarding counter epoch: forwarding")
	require.Contains(t, out, "Dropped batch attempts: 0")
	require.NotContains(t, out, "No statistics available yet")
	require.NotContains(t, out, "No distributed nodes connected")
	require.Nil(t, s.stats)
	require.Zero(t, s.GetDistributedStats().TotalHunters)
	require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	s.UpdateDistributedStats(nil, []ProcessorInfo{{Address: "receiver", ForwardingCounters: &management.ForwardingCounters{Version: 1, CounterEpoch: "successor", DroppedPacketProducts: 7}}})
	s.PreparePresentation(true)
	out = ansi.Strip(s.View())
	require.Contains(t, out, "Forwarding counter epoch: successor")
	require.Contains(t, out, "Dropped packet products: 7")
	require.NotContains(t, out, "counter epoch: forwarding")
	s.UpdateDistributedStats(nil, nil)
	s.PreparePresentation(true)
	require.False(t, s.HasDistributedData())
	require.Contains(t, ansi.Strip(s.View()), "No statistics available yet")
}

func TestForwardingCountersNeverChangeSourceLossRatios(t *testing.T) {
	s := NewStatisticsView()
	value := &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding", DroppedPacketProducts: math.MaxUint64, DroppedPacketProductsSaturated: true, CaptureEventLossObservations: math.MaxUint64}
	for i := 0; i < 3; i++ {
		s.UpdateDistributedStats([]HunterInfo{{ID: "edge", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7}}, []ProcessorInfo{{Address: "receiver", ForwardingCounters: value}})
		stats := s.GetDistributedStats()
		require.EqualValues(t, 7, stats.TotalPacketsDropped)
		require.EqualValues(t, 20, stats.TotalPacketsCaptured)
		require.InDelta(t, 35, stats.OverallDropRate, 1e-12)
		require.Equal(t, "source", stats.HunterContributions[0].CounterEpoch)
	}
}

func TestForwardingCountersNodesActualViewAndSmallViewport(t *testing.T) {
	n := NewNodesView()
	n.SetSize(180, 30)
	value := &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding", DroppedPacketProducts: 7}
	n.SetProcessors([]ProcessorInfo{{Address: "receiver", ForwardingCounters: value}})
	n.selectedProcessorAddr = "receiver"
	value.CounterEpoch = "mutated"
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "Forwarding counter epoch: forwarding")
	require.Contains(t, ansi.Strip(n.View()), "Dropped packet products: 7")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.Greater(t, n.viewport.TotalLineCount(), n.viewport.Height)
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderForwardingCounters(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
		n.viewport.GotoBottom()
		require.Positive(t, n.viewport.YOffset)
	}
}
