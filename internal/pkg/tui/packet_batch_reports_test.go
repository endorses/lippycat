//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/stretchr/testify/require"
)

func TestReceiverBatchReportsAllTUIIngressPathsOwnSnapshots(t *testing.T) {
	for _, path := range []string{"status", "snapshot", "processor join"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			report := &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{Stats: &data.BatchStats{TotalCaptured: 7}}}}
			owner := "root"
			switch path {
			case "status":
				m, _ = m.handlePacketBatchReportsMsg(PacketBatchReportsMsg{Reports: report, ProcessorAddr: owner})
			case "snapshot":
				m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: &management.ProcessorNode{Address: owner, ProcessorId: "receiver", PacketBatchReports: report}})
			case "processor join":
				owner = "child"
				m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "receiver", PacketBatchReports: report}}}}})
			}
			report.Reports[0].Stats.TotalCaptured = 99
			require.EqualValues(t, 7, m.connectionMgr.Processors[owner].PacketBatchReports.Reports[0].Stats.TotalCaptured)
			found := false
			for _, p := range m.getProcessorInfoList() {
				if p.Address == owner {
					found = true
					require.EqualValues(t, 7, p.PacketBatchReports.Reports[0].Stats.TotalCaptured)
				}
			}
			require.True(t, found)
			m, _ = m.handlePacketBatchReportsMsg(PacketBatchReportsMsg{ProcessorAddr: owner})
			require.Nil(t, m.connectionMgr.Processors[owner].PacketBatchReports)
			m, _ = m.handlePacketBatchReportsMsg(PacketBatchReportsMsg{ProcessorAddr: "unknown", Reports: report})
			require.NotContains(t, m.connectionMgr.Processors, "unknown")
		})
	}
}

func TestReceiverBatchReportsDoNotRebaseCurrentHunterStatus(t *testing.T) {
	m := nodeChangeModel()
	m.connectionMgr.HuntersByProcessor["root"] = []components.HunterInfo{{ID: "edge", LastHeartbeat: 71, PacketsCaptured: 13, Status: management.HunterStatus_STATUS_HEALTHY}}
	before := m.connectionMgr.HuntersByProcessor["root"][0]
	for i := 0; i < 3; i++ {
		m, _ = m.handlePacketBatchReportsMsg(PacketBatchReportsMsg{ProcessorAddr: "root", Reports: &management.PacketBatchReportSet{Version: 1, ReceiverId: "root-id", Reports: []*management.PacketBatchReport{{Stats: &data.BatchStats{TotalCaptured: 1000, Dropped: 999}}}}})
		require.Equal(t, before, m.connectionMgr.HuntersByProcessor["root"][0])
	}
}
