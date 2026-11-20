//go:build tui || all

package tui

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestProcessorCountersTUIStatusAndTopologyOwnSnapshots(t *testing.T) {
	for _, path := range []string{"status", "snapshot", "processor join"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor", ProcessedPacketProducts: 7}
			receipt := &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration", AcceptedPacketProducts: 9}
			owner := "root"
			h := &management.ConnectedHunter{HunterId: "edge", PacketReceiptCounters: receipt}
			node := &management.ProcessorNode{Address: owner, ProcessorId: "receiver", PacketWorkCounters: work, Hunters: []*management.ConnectedHunter{h}}
			switch path {
			case "status":
				m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: owner, ProcessorID: "receiver", Hunters: []components.HunterInfo{{ID: "edge", PacketReceiptCounters: receipt, CounterEpoch: "source"}}})
				m, _ = m.handlePacketWorkCountersMsg(PacketWorkCountersMsg{ProcessorAddr: owner, Counters: work})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: node})
			case "processor join":
				owner = "child"
				node.Address = owner
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: node}}}})
			}
			work.CounterEpoch = "mutated"
			receipt.CounterEpoch = "mutated"
			require.Equal(t, "processor", m.connectionMgr.Processors[owner].PacketWorkCounters.CounterEpoch)
			require.Equal(t, "registration", m.connectionMgr.HuntersByProcessor[owner][0].PacketReceiptCounters.CounterEpoch)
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
