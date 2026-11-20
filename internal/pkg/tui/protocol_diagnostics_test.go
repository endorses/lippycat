//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestProtocolDiagnosticsTUIStatusTopologyAndJoinReplaceOwnedState(t *testing.T) {
	for _, path := range []string{"status", "snapshot", "processor join"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			value := types.ProtocolDiagnostics{
				SIPRetry:   &management.SIPRetryTelemetry{Counters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "retry"}},
				PCAPWriter: &management.PcapWriterTelemetry{WriterCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer"}, LifecycleCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "lifecycle"}},
			}
			owner := "root"
			node := &management.ProcessorNode{Address: owner, ProcessorId: "receiver", SipRetry: value.SIPRetry, PcapWriter: value.PCAPWriter}
			switch path {
			case "status":
				m, _ = m.handleProtocolDiagnosticsMsg(ProtocolDiagnosticsMsg{ProcessorAddr: owner, Value: value})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: node})
			case "processor join":
				owner, node.Address = "child", "child"
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: node}}}})
			}
			value.SIPRetry.Counters.CounterEpoch = "changed"
			value.PCAPWriter.WriterCounters.CounterEpoch = "changed"
			owned := m.connectionMgr.Processors[owner].ProtocolDiagnostics
			require.Equal(t, "retry", owned.SIPRetry.Counters.CounterEpoch)
			require.Equal(t, "writer", owned.PCAPWriter.WriterCounters.CounterEpoch)
			require.EqualValues(t, 99, owned.PCAPWriter.LifecycleCounters.Version)
			for _, p := range m.getProcessorInfoList() {
				if p.Address == owner {
					p.ProtocolDiagnostics.SIPRetry.Counters.CounterEpoch = "presentation-mutated"
				}
			}
			require.Equal(t, "retry", owned.SIPRetry.Counters.CounterEpoch)
			node.SipRetry, node.PcapWriter = nil, nil
			switch path {
			case "status":
				m, _ = m.handleProtocolDiagnosticsMsg(ProtocolDiagnosticsMsg{ProcessorAddr: owner})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: node})
			case "processor join":
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: node}}}})
			}
			require.Equal(t, types.ProtocolDiagnostics{}, m.connectionMgr.Processors[owner].ProtocolDiagnostics)
			m, _ = m.handleProtocolDiagnosticsMsg(ProtocolDiagnosticsMsg{ProcessorAddr: "unknown", Value: value})
			require.NotContains(t, m.connectionMgr.Processors, "unknown")
		})
	}
}
