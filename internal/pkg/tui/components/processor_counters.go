//go:build tui || all

package components

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/endorses/lippycat/internal/pkg/types"
)

func diagnosticWorkCount(value uint64, saturated bool) string {
	if saturated {
		return fmt.Sprintf("at least %d", value)
	}
	return fmt.Sprint(value)
}

func processorWorkLines(value *management.PacketWorkCounters) []string {
	if !processorcount.ValidWork(value) {
		return []string{"Processor packet work counters: unavailable"}
	}
	return []string{
		"Processor packet work epoch: " + sanitizeEventText(value.CounterEpoch),
		"Processed packet products: " + diagnosticWorkCount(value.ProcessedPacketProducts, value.ProcessedSaturated),
		"Upstream handed-off packet products: " + diagnosticWorkCount(value.UpstreamHandedOffPacketProducts, value.UpstreamHandedOffSaturated),
		"Cumulative work includes replay/reprocessing; handoff is not downstream custody.",
	}
}

func packetReceiptLines(value *management.PacketReceiptCounters) []string {
	if !processorcount.ValidReceipt(value) {
		return []string{"Packet receipt counters: unavailable"}
	}
	return []string{
		"Packet receipt registration epoch: " + sanitizeEventText(value.CounterEpoch),
		"Accepted packet products: " + diagnosticWorkCount(value.AcceptedPacketProducts, value.CountersSaturated),
		"Current direct registration receipts; not source capture counts or network contact.",
	}
}

func rawPacketReceiverLines(value *management.RawPacketReceiverCounters) []string {
	if !types.ValidRawPacketReceiverCounters(value) {
		return []string{"Terminal packet custody counters: unavailable"}
	}
	committed := "unavailable"
	if value.CommittedPacketProducts != nil {
		committed = diagnosticWorkCount(*value.CommittedPacketProducts, value.GetCommittedSaturated())
		if value.CommittedSaturated == nil {
			committed += " (saturation unknown)"
		}
	}
	return []string{
		"Terminal packet custody epoch: " + sanitizeEventText(value.CounterEpoch),
		"Committed packet products: " + committed,
		"Checkpointed packet products: " + diagnosticWorkCount(value.CheckpointedPacketProducts, value.CheckpointedSaturated),
		"Duplicate packet products: " + diagnosticWorkCount(value.DuplicatePacketProducts, value.DuplicatesSaturated),
		"Late packet observations: " + diagnosticWorkCount(value.LatePacketObservations, value.LateSaturated),
	}
}

func (n *NodesView) renderProcessorCounters() string {
	var lines []string
	if n.selectedProcessorAddr != "" {
		for _, p := range n.processors {
			if p.Address == n.selectedProcessorAddr {
				lines = append(processorWorkLines(p.PacketWorkCounters), rawPacketReceiverLines(p.RawPacketReceiver)...)
				break
			}
		}
	} else if h := n.GetSelectedHunter(); h != nil {
		lines = packetReceiptLines(h.PacketReceiptCounters)
	}
	if len(lines) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteByte('\n')
	for _, line := range lines {
		out.WriteString(nodesview.TruncateString(line, n.width))
		out.WriteByte('\n')
	}
	return out.String()
}

func (s *StatisticsView) renderProcessorCounters() string {
	if s.distributedStats == nil {
		return ""
	}
	var out strings.Builder
	for _, p := range s.distributedStats.ProcessorSummaries {
		fmt.Fprintf(&out, "\nReceiver work %s [%s]\n", sanitizeEventText(p.ProcessorID), sanitizeEventText(p.Address))
		for _, line := range append(processorWorkLines(p.PacketWorkCounters), rawPacketReceiverLines(p.RawPacketReceiver)...) {
			out.WriteString("  " + line + "\n")
		}
	}
	for _, h := range s.distributedStats.HunterContributions {
		fmt.Fprintf(&out, "\nPacket registration receipts %s [%s]\n", sanitizeEventText(h.ID), sanitizeEventText(h.ProcessorAddr))
		for _, line := range packetReceiptLines(h.PacketReceiptCounters) {
			out.WriteString("  " + line + "\n")
		}
	}
	return out.String()
}

func (s *StatisticsView) hasProcessorPacketCounters() bool {
	if s.distributedDirty {
		for _, p := range s.pendingProcessors {
			if processorcount.ValidWork(p.PacketWorkCounters) || types.ValidRawPacketReceiverCounters(p.RawPacketReceiver) {
				return true
			}
		}
		return false
	}
	if s.distributedStats != nil {
		for _, p := range s.distributedStats.ProcessorSummaries {
			if processorcount.ValidWork(p.PacketWorkCounters) || types.ValidRawPacketReceiverCounters(p.RawPacketReceiver) {
				return true
			}
		}
	}
	return false
}
