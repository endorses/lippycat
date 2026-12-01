//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestProcessorCountersTUIStatusAndTopologyOwnSnapshots(t *testing.T) {
	for _, path := range []string{"status", "snapshot", "child snapshot", "processor join"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor", ProcessedPacketProducts: 7}
			receipt := &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration", AcceptedPacketProducts: 9}
			raw := &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "terminal", CommittedPacketProducts: proto.Uint64(0), CommittedSaturated: proto.Bool(false)}
			owner := "root"
			h := &management.ConnectedHunter{HunterId: "edge", PacketReceiptCounters: receipt}
			node := &management.ProcessorNode{Address: owner, ProcessorId: "receiver", PacketWorkCounters: work, RawPacketReceiver: raw, Hunters: []*management.ConnectedHunter{h}}
			switch path {
			case "status":
				m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: owner, ProcessorID: "receiver", Hunters: []components.HunterInfo{{ID: "edge", PacketReceiptCounters: receipt, CounterEpoch: "source"}}})
				m, _ = m.handlePacketWorkCountersMsg(PacketWorkCountersMsg{ProcessorAddr: owner, Counters: work})
				m, _ = m.handleRawPacketReceiverCountersMsg(RawPacketReceiverCountersMsg{ProcessorAddr: owner, Counters: raw})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: node})
			case "child snapshot":
				owner = "child"
				node.Address = owner
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{ProcessorId: "root-id", DownstreamProcessors: []*management.ProcessorNode{node}}})
			case "processor join":
				owner = "child"
				node.Address = owner
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: node}}}})
			}
			work.CounterEpoch = "mutated"
			receipt.CounterEpoch = "mutated"
			raw.CounterEpoch = "mutated"
			*raw.CommittedPacketProducts = 99
			require.Equal(t, "processor", m.connectionMgr.Processors[owner].PacketWorkCounters.CounterEpoch)
			require.Equal(t, "registration", m.connectionMgr.HuntersByProcessor[owner][0].PacketReceiptCounters.CounterEpoch)
			require.Equal(t, "terminal", m.connectionMgr.Processors[owner].RawPacketReceiver.CounterEpoch)
			require.Equal(t, proto.Uint64(0), m.connectionMgr.Processors[owner].RawPacketReceiver.CommittedPacketProducts)
			for _, summary := range m.uiState.StatisticsView.GetDistributedStats().ProcessorSummaries {
				if summary.Address == owner {
					require.Equal(t, "terminal", summary.RawPacketReceiver.GetCounterEpoch())
				} else {
					require.Nil(t, summary.RawPacketReceiver)
				}
			}
			m, _ = m.handleRawPacketReceiverCountersMsg(RawPacketReceiverCountersMsg{ProcessorAddr: owner})
			require.Nil(t, m.connectionMgr.Processors[owner].RawPacketReceiver)
			m, _ = m.handlePacketWorkCountersMsg(PacketWorkCountersMsg{ProcessorAddr: owner})
			require.Nil(t, m.connectionMgr.Processors[owner].PacketWorkCounters)
			m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: owner, ProcessorID: "receiver", Hunters: []components.HunterInfo{{ID: "edge", ProcessorAddr: owner, CounterEpoch: "older-source"}}})
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].PacketReceiptCounters)
			require.Equal(t, "older-source", m.connectionMgr.HuntersByProcessor[owner][0].CounterEpoch)
		})
	}
}

func TestProcessorReceiptTUIHunterJoinWithoutSourceStats(t *testing.T) {
	m := nodeChangeModel()
	message := nodeJoin("root-id", "edge")
	message.Update.GetHunterConnected().Hunter.PacketReceiptCounters = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
	m, _ = m.handleTopologyUpdateMsg(message)
	got := m.connectionMgr.HuntersByProcessor["root"][0]
	require.True(t, got.StatsUnavailable)
	require.Equal(t, "registration", got.PacketReceiptCounters.CounterEpoch)
	message.Update.GetHunterConnected().Hunter.PacketReceiptCounters.CounterEpoch = "changed"
	require.Equal(t, "registration", got.PacketReceiptCounters.CounterEpoch)
}
