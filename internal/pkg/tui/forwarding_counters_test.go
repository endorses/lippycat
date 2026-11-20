//go:build tui || all

package tui

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestForwardingCountersTUIStatusAndTopologyOwnEpoch(t *testing.T) {
	for _, path := range []string{"status", "snapshot", "processor join"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			value := &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding", DroppedBatchAttempts: 7}
			owner := "root"
			node := &management.ProcessorNode{Address: owner, ProcessorId: "receiver", ForwardingCounters: value}
			switch path {
			case "status":
				m, _ = m.handleForwardingCountersMsg(ForwardingCountersMsg{ProcessorAddr: owner, Counters: value})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: node})
			case "processor join":
				owner = "child"
				node.Address = owner
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: node}}}})
			}
			value.CounterEpoch = "changed"
			value.DroppedBatchAttempts = 99
			require.Equal(t, "forwarding", m.connectionMgr.Processors[owner].ForwardingCounters.CounterEpoch)
			require.EqualValues(t, 7, m.connectionMgr.Processors[owner].ForwardingCounters.DroppedBatchAttempts)
			m, _ = m.handleForwardingCountersMsg(ForwardingCountersMsg{ProcessorAddr: owner})
			require.Nil(t, m.connectionMgr.Processors[owner].ForwardingCounters)
			m, _ = m.handleForwardingCountersMsg(ForwardingCountersMsg{ProcessorAddr: "unknown", Counters: value})
			require.NotContains(t, m.connectionMgr.Processors, "unknown")
		})
	}
}
