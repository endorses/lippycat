//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTopologyConversionsPreserveStageLossCountersAndAvailability(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, state := range []string{"reported", "zero", "legacy", "unavailable"} {
			t.Run(path+"/"+state, func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge"}
				if state != "unavailable" {
					hunter.Stats = &management.HunterStats{}
				}
				if state == "reported" {
					hunter.Stats = &management.HunterStats{CaptureLosses: 11, AnalysisLosses: 12, QueueLosses: 13, UnsupportedKindLosses: 14, TransportLosses: 15, RetirementDiscards: proto.Uint64(7), ShutdownDiscardedPacketProducts: proto.Uint64(4), ManagerRetirementDiscardedPacketProducts: proto.Uint64(8), ForwardingRepresentationRefusedPacketProducts: proto.Uint64(9), BestEffortNoStreamPacketProducts: proto.Uint64(2), BestEffortEncodingErrorPacketProducts: proto.Uint64(6)}
					hunter.Stats.BestEffortDiskWriteFailedPacketProducts = proto.Uint64(3)
					hunter.Stats.BestEffortDiskCapacityRefusedPacketProducts = proto.Uint64(3)
					hunter.Stats.DnsAnalysisLostOriginalRecords = proto.Uint64(3)
					hunter.Stats.PacketAnalysisLostOriginalRecords = proto.Uint64(3)
				}
				if state == "zero" {
					hunter.Stats.BestEffortDiskWriteFailedPacketProducts = proto.Uint64(0)
					hunter.Stats.BestEffortDiskCapacityRefusedPacketProducts = proto.Uint64(0)
					hunter.Stats.DnsAnalysisLostOriginalRecords = proto.Uint64(0)
					hunter.Stats.PacketAnalysisLostOriginalRecords = proto.Uint64(0)
					hunter.Stats.RetirementDiscards = proto.Uint64(0)
					hunter.Stats.ManagerRetirementDiscardedPacketProducts = proto.Uint64(0)
					hunter.Stats.ForwardingRepresentationRefusedPacketProducts = proto.Uint64(0)
					hunter.Stats.BestEffortNoStreamPacketProducts = proto.Uint64(0)
					hunter.Stats.BestEffortEncodingErrorPacketProducts = proto.Uint64(0)
				}
				owner := "root"
				switch path {
				case "join":
					message := nodeJoin("root-id", "edge")
					message.Update.GetHunterConnected().Hunter = hunter
					m, _ = m.handleTopologyUpdateMsg(message)
				case "processor join":
					owner = "child"
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{hunter}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{Address: "root", ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{hunter}}})
				}
				require.Len(t, m.connectionMgr.HuntersByProcessor[owner], 1)
				got := m.connectionMgr.HuntersByProcessor[owner][0]
				require.Equal(t, state == "reported" || state == "zero", got.BestEffortDiskWriteFailedPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.BestEffortDiskCapacityRefusedPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.DnsAnalysisLostOriginalRecordsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.PacketAnalysisLostOriginalRecordsKnown)
				require.Equal(t, hunter.Stats.GetBestEffortDiskWriteFailedPacketProducts(), got.BestEffortDiskWriteFailedPacketProducts)
				require.Equal(t, hunter.Stats.GetBestEffortDiskCapacityRefusedPacketProducts(), got.BestEffortDiskCapacityRefusedPacketProducts)
				require.Equal(t, hunter.Stats.GetDnsAnalysisLostOriginalRecords(), got.DnsAnalysisLostOriginalRecords)
				require.Equal(t, hunter.Stats.GetPacketAnalysisLostOriginalRecords(), got.PacketAnalysisLostOriginalRecords)
				require.Equal(t, state == "unavailable", got.StatsUnavailable)
				require.Equal(t, state == "reported", got.ShutdownDiscardedPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.ManagerRetirementDiscardedPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.ForwardingRepresentationRefusedPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.BestEffortNoStreamPacketProductsKnown)
				require.Equal(t, state == "reported" || state == "zero", got.BestEffortEncodingErrorPacketProductsKnown)
				require.Equal(t, hunter.Stats.GetShutdownDiscardedPacketProducts(), got.ShutdownDiscardedPacketProducts)
				require.Equal(t, hunter.Stats.GetManagerRetirementDiscardedPacketProducts(), got.ManagerRetirementDiscardedPacketProducts)
				require.Equal(t, hunter.Stats.GetForwardingRepresentationRefusedPacketProducts(), got.ForwardingRepresentationRefusedPacketProducts)
				require.Equal(t, hunter.Stats.GetBestEffortNoStreamPacketProducts(), got.BestEffortNoStreamPacketProducts)
				require.Equal(t, hunter.Stats.GetBestEffortEncodingErrorPacketProducts(), got.BestEffortEncodingErrorPacketProducts)
				require.Equal(t, state == "reported" || state == "zero", got.RetirementDiscardsKnown)
				if state == "reported" {
					require.EqualValues(t, 7, got.RetirementDiscards)
				} else {
					require.Zero(t, got.RetirementDiscards)
				}
				if state == "reported" {
					require.Equal(t, []uint64{11, 12, 13, 14, 15}, []uint64{got.CaptureLosses, got.AnalysisLosses, got.QueueLosses, got.UnsupportedKindLosses, got.TransportLosses})
				} else {
					require.Equal(t, []uint64{0, 0, 0, 0, 0}, []uint64{got.CaptureLosses, got.AnalysisLosses, got.QueueLosses, got.UnsupportedKindLosses, got.TransportLosses})
				}
			})
		}
	}
}

func TestTopologyConversionsOwnSourceStatsReportedTriState(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, state := range []string{"unknown", "not reported", "reported"} {
			t.Run(path+"/"+state, func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CaptureLosses: 11}}
				if state != "unknown" {
					reported := state == "reported"
					hunter.SourceStatsReported = &reported
				}
				owner := "root"
				switch path {
				case "join":
					message := nodeJoin("root-id", "edge")
					message.Update.GetHunterConnected().Hunter = hunter
					m, _ = m.handleTopologyUpdateMsg(message)
				case "processor join":
					owner = "child"
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{hunter}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{Address: "root", ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{hunter}}})
				}
				require.Len(t, m.connectionMgr.HuntersByProcessor[owner], 1)
				got := m.connectionMgr.HuntersByProcessor[owner][0]
				require.False(t, got.StatsUnavailable, "object presence is separate from source availability")
				require.EqualValues(t, 11, got.CaptureLosses, "received snapshot is preserved independently of availability")
				if state == "unknown" {
					require.Nil(t, got.SourceStatsReported)
				} else {
					require.NotNil(t, got.SourceStatsReported)
					require.Equal(t, state == "reported", *got.SourceStatsReported)
					*hunter.SourceStatsReported = !*hunter.SourceStatsReported
					require.Equal(t, state == "reported", *got.SourceStatsReported, "topology availability pointer is detached")
				}
			})
		}
	}
}
