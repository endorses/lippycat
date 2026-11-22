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

func eventDeliveryTestStatus() *management.EventLossStatus {
	return &management.EventLossStatus{Version: 1, SourceNodeId: "source", CollectorEpoch: "collector", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "dispatcher"}, Producer: &management.EventLossProducerStatus{ProducerSessionId: "session", Delivery: &management.EventDeliveryCounters{Version: 1, CounterEpoch: "delivery"}, Spool: &management.EventLossSpoolStatus{Available: true, RetentionAvailable: true, RetentionVersion: 1, OldestAgeState: "known"}}}
}

func TestEventLossDeliveryIndependentAvailabilityBoundsAndRetention(t *testing.T) {
	independent := eventDeliveryTestStatus()
	independent.Producer.Saturated = true
	independent.Producer.Spool.Saturated = true
	text := renderSourceEventLossStatus("edge", independent, true)
	require.Contains(t, text, "Batch send attempts: 0")
	require.NotContains(t, text, "Batch send attempts: at least")
	require.Contains(t, text, "logical record bytes 0; physical record bytes 0")
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "saturated"} {
		t.Run(state, func(t *testing.T) {
			value := eventDeliveryTestStatus()
			d := value.Producer.Delivery
			switch state {
			case "absent":
				value.Producer.Delivery = nil
			case "empty":
				d.CounterEpoch = ""
			case "future":
				d.Version = 2
				d.BatchSendAttempts = 987654
			case "maximum", "saturated":
				d.BatchSendAttempts = math.MaxUint64
				d.EventProductSendAttempts = math.MaxUint64
				d.RepeatBatchSendAttempts = math.MaxUint64
				d.RepeatEventProductSendAttempts = math.MaxUint64
				d.UnclassifiedBatchSendAttempts = math.MaxUint64
				d.UnclassifiedEventProductSendAttempts = math.MaxUint64
				d.AcknowledgedBatches = math.MaxUint64
				d.AcknowledgedEventProducts = math.MaxUint64
				d.AckControls = math.MaxUint64
				d.DuplicateAckControls = math.MaxUint64
				d.NonadvancingAckControls = math.MaxUint64
				d.IndependentLossReportAttempts = math.MaxUint64
				d.IndependentLossReportSuccesses = math.MaxUint64
				d.CountersSaturated = state == "saturated"
			}
			before := proto.Clone(value)
			text := renderSourceEventLossStatus("edge", value, true)
			require.True(t, proto.Equal(before, value), "presentation is passive")
			require.Contains(t, text, "Dispatcher counter epoch: dispatcher")
			require.Contains(t, text, "logical record bytes 0; physical record bytes 0")
			require.Contains(t, text, "Oldest retained event record age: 0s")
			if state == "absent" || state == "empty" || state == "future" {
				require.Contains(t, text, "Event delivery counters: unavailable")
				require.NotContains(t, text, "987654")
			} else {
				require.Contains(t, text, "Event delivery counter epoch: delivery")
				require.Contains(t, text, "not unique losses, rates or source health")
				if state == "zero" {
					require.Contains(t, text, "Batch send attempts: 0")
				}
				if state == "maximum" {
					require.Contains(t, text, "Batch send attempts: 18446744073709551615")
					require.NotContains(t, text, "at least")
				}
				if state == "saturated" {
					require.Contains(t, text, "Batch send attempts: at least 18446744073709551615")
					require.Contains(t, text, "ACK controls: at least 18446744073709551615")
				}
			}
		})
	}
	for _, state := range []string{"legacy", "future", "unavailable", "candidate unavailable", "negative age", "unknown age", "restored_unknown", "empty", "closed"} {
		t.Run(state, func(t *testing.T) {
			value := eventDeliveryTestStatus()
			spool := value.Producer.Spool
			switch state {
			case "legacy":
				spool.RetentionVersion = 0
			case "future":
				spool.RetentionVersion = 2
			case "unavailable":
				spool.Available = false
			case "candidate unavailable":
				spool.RetentionAvailable = false
				spool.LogicalRecordBytes = 987654
				spool.Pending = []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_CAPTURE, CountOnly: 7}}
			case "negative age":
				spool.OldestAgeNs = -1
			case "unknown age":
				spool.OldestAgeState = "untrusted\n\x1b[31m"
			case "restored_unknown":
				spool.OldestAgeState = "restored_unknown"
			case "empty":
				spool.OldestAgeState = "empty"
			case "closed":
				spool.Closed = true
				spool.DurabilityUncertain = true
			}
			text := renderSourceEventLossStatus("edge", value, true)
			require.Contains(t, text, "Event delivery counter epoch: delivery", "retention qualification cannot erase a separate delivery owner")
			switch state {
			case "candidate unavailable":
				require.Contains(t, text, "Event record retention: unavailable")
				require.Contains(t, text, "Spool pending")
				require.NotContains(t, text, "Spool loss observations: unavailable")
				require.NotContains(t, text, "987654")
			case "legacy", "future":
				require.Contains(t, text, "Event record retention: unavailable")
			case "unavailable":
				require.Contains(t, text, "Spool loss observations: unavailable")
			case "empty":
				require.Contains(t, text, "record age: empty")
			case "closed":
				require.Contains(t, text, "last held metadata")
			case "restored_unknown":
				require.Contains(t, text, "unavailable (restored age unknown)")
			default:
				require.Contains(t, text, "record age: unavailable")
				require.NotContains(t, text, "untrusted")
			}
		})
	}
}

func TestEventLossDeliveryActualViewsZeroLocalAndReplacement(t *testing.T) {
	value := eventDeliveryTestStatus()
	s := NewStatisticsView()
	s.SetSize(220, 240)
	s.SetSubView(SubViewDistributed)
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", EventLossStatus: value}}, nil)
	value.Producer.Delivery.CounterEpoch = "mutated input"
	s.PreparePresentation(true)
	text := ansi.Strip(s.View())
	require.Contains(t, text, "Event delivery counter epoch: delivery")
	require.Contains(t, text, "Batch send attempts: 0")
	require.NotContains(t, text, "No statistics available yet")
	require.Nil(t, s.stats)
	require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
	require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	value = eventDeliveryTestStatus()
	value.Producer.Delivery.CounterEpoch = "new-delivery"
	value.Producer.Delivery.BatchSendAttempts = 9
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", EventLossStatus: value}}, nil)
	s.PreparePresentation(true)
	text = ansi.Strip(s.View())
	require.Contains(t, text, "counter epoch: new-delivery")
	require.Contains(t, text, "Batch send attempts: 9")
	require.NotContains(t, text, "counter epoch: delivery\n")
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge"}}, nil)
	s.PreparePresentation(true)
	require.NotContains(t, ansi.Strip(s.View()), "counter epoch: new-delivery")

	n := NewNodesView()
	n.SetSize(220, 240)
	n.SetProcessors([]ProcessorInfo{{Address: "receiver", Hunters: []HunterInfo{{ID: "edge", EventLossStatus: eventDeliveryTestStatus()}}}})
	n.selectedProcessorAddr = "receiver"
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "Event delivery counter epoch: delivery")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderHunterEventLossStatus(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
		n.viewport.GotoBottom()
		require.Positive(t, n.viewport.YOffset)
	}
}

func TestEventLossDeliveryDoesNotChangeSourceLossRatiosAndSanitizesText(t *testing.T) {
	value := eventDeliveryTestStatus()
	value.Producer.Delivery.CounterEpoch = strings.Repeat("e", 4000) + "\n\x1b[31m"
	value.Producer.Delivery.BatchSendAttempts = math.MaxUint64
	value.Producer.Delivery.CountersSaturated = true
	s := NewStatisticsView()
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge\n\x1b[31m", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7, EventLossStatus: value}}, nil)
	stats := s.GetDistributedStats()
	require.EqualValues(t, 7, stats.TotalPacketsDropped)
	require.InDelta(t, 35, stats.OverallDropRate, 1e-12)
	text := renderSourceEventLossStatus("edge\n\x1b[31m", value, true)
	require.NotContains(t, text, "\x1b")
	require.NotContains(t, text, "edge\n")
	require.Less(t, len(text), 4000)
}
