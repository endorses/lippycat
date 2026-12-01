//go:build tui || all

package components

import (
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func packetQueueFixture() *data.PacketQueueTelemetry {
	return &data.PacketQueueTelemetry{Version: 1,
		Capture:           &data.CapturePacketQueues{OwnerEpoch: "capture"},
		InputPayload:      &data.CaptureInputPayloadReservation{OwnerEpoch: "input"},
		ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward"},
		BatchQueue:        &data.PacketBatchQueue{OwnerEpoch: "batch"},
	}
}

func TestStatisticsCaptureOccupancyUsesOnlyReportedQueueOwners(t *testing.T) {
	shared, zero := packetQueueFixture(), packetQueueFixture()
	shared.Capture.OwnerEpoch = "shared-owner"
	shared.Capture.RegularLen, shared.Capture.RegularCapacity = 3, 5
	zero.Capture.OwnerEpoch = "zero-owner"
	yes, no := true, false
	hunters := []HunterInfo{
		{ID: "edge", ProcessorAddr: "first", PacketQueues: shared, CountersSaturated: &yes},
		{ID: "edge", ProcessorAddr: "second", PacketQueues: shared},
		{ID: "zero", PacketQueues: zero},
		{ID: "legacy", CaptureBufferRegularLen: 88, CaptureBufferRegularCapacity: 99},
		{ID: "absent", SourceStatsReported: &no, PacketQueues: shared},
	}
	view := NewStatisticsView()
	view.UpdateDistributedStats(hunters, nil)
	stats := view.GetDistributedStats()
	rendered := ansi.Strip(view.renderDistributedSubView())
	require.Contains(t, rendered, "Source packet queue observations")
	require.Equal(t, 2, strings.Count(rendered, "Capture queue owner epoch: shared-owner"))
	require.Equal(t, 2, strings.Count(rendered, "regular 3/5; SIP 0/0; output 0/0"))
	require.Contains(t, rendered, "regular 0/0; SIP 0/0; output 0/0")
	require.Equal(t, 2, strings.Count(rendered, "Packet queue observations: unavailable"))
	require.NotContains(t, rendered, "  Capture queues: ")
	require.NotContains(t, rendered, "88/99")
	for _, h := range stats.HunterContributions {
		if h.ID == "legacy" {
			require.EqualValues(t, 88, h.CaptureBufferRegularLen)
			require.EqualValues(t, 99, h.CaptureBufferRegularCapacity)
		}
	}
}

func TestPacketQueuePresentationAvailabilityUnitsAndOwnerIsolation(t *testing.T) {
	for _, value := range []*data.PacketQueueTelemetry{nil, {}, {Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "future", RegularLen: 98, RegularCapacity: 99}}} {
		require.Equal(t, []string{"Packet queue observations: unavailable"}, packetqueuetelemetry.Lines(value))
	}
	zero := packetQueueFixture()
	text := strings.Join(packetqueuetelemetry.Lines(zero), "\n")
	for _, want := range []string{"slots approximate", "regular 0/0; SIP 0/0; output 0/0", "Input reserved bytes/limit: 0/0; regular subset 0/0 bytes", "may overlap; never add", "Forwarding reserved bytes/limit: 0/0 = backing union 0 + credit 0 bytes; allocation groups 0", "0/0 batches"} {
		require.Contains(t, text, want)
	}
	for _, forbidden := range []string{"%", "NaN", "Inf"} {
		require.NotContains(t, text, forbidden)
	}
	for _, owner := range []string{"capture", "input", "forward", "batch"} {
		for _, invalid := range []string{"missing", "epoch", "gauge"} {
			t.Run(owner+"/"+invalid, func(t *testing.T) {
				q := packetQueueFixture()
				label := ""
				switch owner {
				case "capture":
					label = "Capture packet queues"
					q.Capture.OwnerEpoch = ""
					if invalid == "missing" {
						q.Capture = nil
					}
					if invalid == "gauge" {
						q.Capture.OwnerEpoch = owner
						q.Capture.RegularLen = 1
					}
				case "input":
					label = "Capture input payload reservation"
					q.InputPayload.OwnerEpoch = ""
					if invalid == "missing" {
						q.InputPayload = nil
					}
					if invalid == "gauge" {
						q.InputPayload.OwnerEpoch = owner
						q.InputPayload.RegularReservedBytes = 1
					}
				case "forward":
					label = "Forwarding payload reservation"
					q.ForwardingPayload.OwnerEpoch = ""
					if invalid == "missing" {
						q.ForwardingPayload = nil
					}
					if invalid == "gauge" {
						q.ForwardingPayload.OwnerEpoch = owner
						q.ForwardingPayload.BackingBytes = 1
					}
				case "batch":
					label = "Packet batch queue"
					q.BatchQueue.OwnerEpoch = ""
					if invalid == "missing" {
						q.BatchQueue = nil
					}
					if invalid == "gauge" {
						q.BatchQueue.OwnerEpoch = owner
						q.BatchQueue.Len = 1
					}
				}
				text := strings.Join(packetqueuetelemetry.Lines(q), "\n")
				require.Contains(t, text, label+": unavailable")
				require.Equal(t, 1, strings.Count(strings.ReplaceAll(text, "Packet staging/sender holdings: unavailable", ""), "unavailable"))
			})
		}
	}
	max := packetQueueFixture()
	max.InputPayload.ReservedBytes, max.InputPayload.ByteLimit = math.MaxUint64, math.MaxUint64
	max.InputPayload.RegularReservedBytes, max.InputPayload.RegularByteLimit = math.MaxUint64, math.MaxUint64
	max.ForwardingPayload.ReservedBytes, max.ForwardingPayload.ByteLimit, max.ForwardingPayload.BackingBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64
	text = strings.Join(packetqueuetelemetry.Lines(max), "\n")
	require.NotContains(t, strings.ReplaceAll(text, "Packet staging/sender holdings: unavailable", ""), "unavailable")
	max.ForwardingPayload.CreditBytes = 1
	text = strings.Join(packetqueuetelemetry.Lines(max), "\n")
	require.Contains(t, text, "Forwarding payload reservation: unavailable")
	require.Contains(t, text, "Input reserved bytes/limit: 18446744073709551615/18446744073709551615")
}

func TestPacketQueueInvalidGaugesCannotQualifyOtherOwners(t *testing.T) {
	for _, test := range []struct {
		name, unavailable string
		mutate            func(*data.PacketQueueTelemetry)
	}{
		{"sip slots", "Capture packet queues", func(q *data.PacketQueueTelemetry) { q.Capture.SipLen = 1 }},
		{"output slots", "Capture packet queues", func(q *data.PacketQueueTelemetry) { q.Capture.OutputLen = 1 }},
		{"input total", "Capture input payload reservation", func(q *data.PacketQueueTelemetry) { q.InputPayload.ReservedBytes = 1 }},
		{"input regular total subset", "Capture input payload reservation", func(q *data.PacketQueueTelemetry) {
			q.InputPayload.RegularReservedBytes, q.InputPayload.RegularByteLimit, q.InputPayload.ByteLimit = 1, 1, 1
		}},
		{"input regular limit subset", "Capture input payload reservation", func(q *data.PacketQueueTelemetry) { q.InputPayload.RegularByteLimit = 1 }},
		{"forward total", "Forwarding payload reservation", func(q *data.PacketQueueTelemetry) {
			q.ForwardingPayload.ReservedBytes, q.ForwardingPayload.CreditBytes = 1, 1
		}},
		{"forward decomposition", "Forwarding payload reservation", func(q *data.PacketQueueTelemetry) {
			q.ForwardingPayload.ReservedBytes, q.ForwardingPayload.ByteLimit = 1, 1
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := packetQueueFixture()
			test.mutate(q)
			text := strings.Join(packetqueuetelemetry.Lines(q), "\n")
			require.Contains(t, text, test.unavailable+": unavailable")
			require.Equal(t, 1, strings.Count(strings.ReplaceAll(text, "Packet staging/sender holdings: unavailable", ""), "unavailable"))
		})
	}
}

func TestPacketQueueActualViewsClearUnavailableAndFutureOwners(t *testing.T) {
	for _, state := range []string{"nil", "future", "empty epoch", "unreported", "stats unavailable"} {
		t.Run(state, func(t *testing.T) {
			q := packetQueueFixture()
			h := HunterInfo{ID: "edge", PacketQueues: q}
			switch state {
			case "nil":
				h.PacketQueues = nil
			case "future":
				q.Version = 99
			case "empty epoch":
				q.Capture.OwnerEpoch = ""
			case "unreported":
				reported := false
				h.SourceStatsReported = &reported
			case "stats unavailable":
				h.StatsUnavailable = true
			}
			s := NewStatisticsView()
			s.SetSize(180, 300)
			s.SetSubView(SubViewDistributed)
			s.UpdateDistributedStats([]HunterInfo{{ID: "edge", PacketQueues: packetQueueFixture()}}, nil)
			s.PreparePresentation(true)
			s.UpdateDistributedStats([]HunterInfo{h}, nil)
			s.PreparePresentation(true)
			n := NewNodesView()
			n.SetSize(180, 300)
			n.SetHunters([]HunterInfo{{ID: "edge", PacketQueues: packetQueueFixture()}})
			n.selectedIndex = 0
			n.updateViewportContent()
			n.PreparePresentation()
			n.SetHunters([]HunterInfo{h})
			n.selectedIndex = 0
			n.updateViewportContent()
			n.PreparePresentation()
			for _, text := range []string{ansi.Strip(s.View()), ansi.Strip(n.View())} {
				if state == "empty epoch" {
					require.Contains(t, text, "Capture packet queues: unavailable")
					require.Contains(t, text, "Batch queue owner epoch: batch")
				} else {
					require.Contains(t, text, "Packet queue observations: unavailable")
					require.NotContains(t, text, "Batch queue owner epoch: batch")
				}
				require.NotContains(t, text, "Capture queue owner epoch: capture")
			}
		})
	}
}

func TestPacketQueueStatisticsActualZeroLocalViewsAndUnchangedSourceTotals(t *testing.T) {
	s := NewStatisticsView()
	s.SetSize(180, 300)
	s.SetSubView(SubViewDistributed)
	q := packetQueueFixture()
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", ProcessorAddr: "receiver", PacketQueues: q}}, nil)
	q.Capture.OwnerEpoch = "changed"
	s.PreparePresentation(true)
	text := ansi.Strip(s.View())
	require.Contains(t, text, "Source packet queue observations")
	require.Contains(t, text, "Capture queue owner epoch: capture")
	require.Contains(t, text, "0/0 batches")
	require.NotContains(t, text, "No statistics available yet")
	require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
	require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	require.Nil(t, s.stats)
	for _, width := range []int{20, 40} {
		s.SetSize(width, 5)
		s.PreparePresentation(true)
		s.viewport.GotoBottom()
		require.LessOrEqual(t, strings.Count(s.View(), "\n")+1, 5)
		for _, line := range strings.Split(s.View(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	s.SetSize(180, 300)
	q = packetQueueFixture()
	q.Capture.RegularLen, q.Capture.RegularCapacity = 7, 8
	h := HunterInfo{ID: "edge", ProcessorAddr: "receiver", CounterEpoch: "source", PacketsCaptured: 20, PacketsDropped: 7, PacketQueues: q}
	for i := 0; i < 3; i++ {
		s.UpdateDistributedStats([]HunterInfo{h}, nil)
		s.PreparePresentation(true)
		ds := s.GetDistributedStats()
		require.EqualValues(t, 20, ds.TotalPacketsCaptured)
		require.EqualValues(t, 7, ds.TotalPacketsDropped)
		require.InDelta(t, 35, ds.OverallDropRate, 1e-12)
		require.Equal(t, "source", ds.HunterContributions[0].CounterEpoch)
	}
	h.PacketQueues = nil
	s.UpdateDistributedStats([]HunterInfo{h}, nil)
	s.PreparePresentation(true)
	require.Contains(t, s.renderHunterPacketQueues(), "Packet queue observations: unavailable")
	require.NotContains(t, s.renderHunterPacketQueues(), "regular 7/8")
}

func TestPacketQueueNodesActualViewClonesSelectionAndViewport(t *testing.T) {
	n := NewNodesView()
	n.SetSize(180, 300)
	q := packetQueueFixture()
	n.SetHunters([]HunterInfo{{ID: "edge", PacketQueues: q}})
	q.Capture.OwnerEpoch = "mutated"
	n.selectedIndex = 0
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "Capture queue owner epoch: capture")
	require.Contains(t, ansi.Strip(n.View()), "0/0 batches")
	q = packetQueueFixture()
	q.Capture.OwnerEpoch = "replacement\n\x1bhidden"
	n.SetProcessors([]ProcessorInfo{{Address: "receiver"}})
	n.AddHunter("receiver", HunterInfo{ID: "edge", PacketQueues: q})
	q.Capture.OwnerEpoch = "borrowed"
	n.selectedProcessorAddr = ""
	n.selectedIndex = 0
	n.updateViewportContent()
	n.PreparePresentation()
	text := ansi.Strip(n.View())
	require.Contains(t, text, "replacement  hidden")
	require.NotContains(t, text, "borrowed")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.renderPacketQueues(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	n.selectedProcessorAddr = "receiver"
	require.Empty(t, n.renderPacketQueues())
}

func TestPacketQueueHistoricalReportsStaySeparateAndDetached(t *testing.T) {
	q := packetQueueFixture()
	q.BatchQueue.OwnerEpoch = "historical-owner"
	report := receiverReportFixture()
	report.Reports[0].Stats.PacketQueues = q
	s := NewStatisticsView()
	s.SetSize(180, 300)
	s.SetSubView(SubViewDistributed)
	s.UpdateDistributedStats([]HunterInfo{{ID: "edge", PacketQueues: packetQueueFixture()}}, []ProcessorInfo{{Address: "receiver", PacketBatchReports: report}})
	q.BatchQueue.OwnerEpoch = "mutated"
	s.PreparePresentation(true)
	text := ansi.Strip(s.View())
	require.Contains(t, text, "historical report, not current source queues")
	require.Contains(t, text, "Batch queue owner epoch: historical-owner")
	require.Contains(t, s.renderHunterPacketQueues(), "Batch queue owner epoch: batch")
	require.NotContains(t, s.renderHunterPacketQueues(), "historical-owner")
	require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
	require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
	for _, value := range []*data.PacketQueueTelemetry{nil, {Version: 99}} {
		report.Reports[0].Stats.PacketQueues = value
		text := strings.Join(packetBatchReportLines(report), "\n")
		require.Contains(t, text, "Packet queue observations: unavailable")
		require.NotContains(t, text, "historical-owner")
	}
}

func TestPacketQueueMetadataAllowanceActualViews(t *testing.T) {
	q := packetQueueFixture()
	q.Version = 2
	q.ForwardingPayload.MetadataBytes = proto.Uint64(7)
	q.ForwardingPayload.ReservedBytes = 7
	q.ForwardingPayload.ByteLimit = 100
	view := NewStatisticsView()
	view.SetSize(180, 300)
	view.SetSubView(SubViewDistributed)
	view.UpdateDistributedStats([]HunterInfo{{ID: "metadata-edge", PacketQueues: q}}, nil)
	view.PreparePresentation(true)
	require.Contains(t, ansi.Strip(view.View()), "metadata allowance 7")
	n := NewNodesView()
	n.SetSize(180, 300)
	n.SetHunters([]HunterInfo{{ID: "metadata-edge", PacketQueues: q}})
	n.selectedIndex = 0
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "metadata allowance 7")
}

func TestPacketHoldingActualViewsDistinguishUnknownZeroAndRetiringOwners(t *testing.T) {
	q := packetQueueFixture()
	q.Version = 2
	q.ForwardingPayload.MetadataBytes = proto.Uint64(0)
	q.HoldingsAvailable = proto.Bool(true)
	q.Holdings = []*data.PacketHoldingObservation{{Kind: 2, OwnerEpoch: "registry\n\x1b[31m", ActiveOwners: 2, Available: true, PacketProducts: 3, BatchSlots: 2, BatchCapacity: proto.Uint64(2)}}
	s := NewStatisticsView()
	s.SetSize(180, 300)
	s.SetSubView(SubViewDistributed)
	s.UpdateDistributedStats([]HunterInfo{{ID: "held-source", PacketQueues: q}}, nil)
	s.PreparePresentation(true)
	require.Contains(t, ansi.Strip(s.View()), "active owners 2")
	require.Contains(t, ansi.Strip(s.View()), "held packet-product references/capacity: 3/unavailable; batch holdings/capacity: 2/2")
	n := NewNodesView()
	n.SetSize(180, 300)
	n.SetHunters([]HunterInfo{{ID: "held-source", PacketQueues: q}})
	n.selectedIndex = 0
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "active owners 2")
	for _, width := range []int{20, 40} {
		n.SetSize(width, 5)
		n.PreparePresentation()
		n.viewport.GotoBottom()
		require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 5)
		for _, line := range strings.Split(n.View(), "\n") {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
		}
	}
	s.UpdateDistributedStats([]HunterInfo{{ID: "held-source", PacketQueues: packetQueueFixture()}}, nil)
	s.PreparePresentation(true)
	require.Contains(t, ansi.Strip(s.View()), "Packet staging/sender holdings: unavailable")
	require.NotContains(t, ansi.Strip(s.View()), "active owners 2")
	q.Holdings[0].PacketProducts = 0
	q.Holdings[0].PacketCapacity = proto.Uint64(0)
	q.Holdings[0].BatchSlots = 0
	s.UpdateDistributedStats([]HunterInfo{{ID: "held-source", PacketQueues: q}}, nil)
	s.PreparePresentation(true)
	require.Contains(t, ansi.Strip(s.View()), "held packet-product references/capacity: 0/0")
	require.Zero(t, s.GetDistributedStats().TotalPacketsCaptured)
	require.Zero(t, s.GetDistributedStats().TotalPacketsDropped)
}
