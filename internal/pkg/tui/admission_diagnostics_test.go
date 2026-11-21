//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestAdmissionDiagnosticsTUIAllTopologyPathsOwnAndClear(t *testing.T) {
	for _, path := range []string{"status", "join", "processor join", "snapshot"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			h := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CounterEpoch: "source", MediaRules: &management.MediaRuleStatus{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "rules"}}, LearnedRules: &management.LearnedRuleStatus{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "rules"}}, RtpEbpf: &management.MediaAdmissionStatus{MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}}}}
			owner := "root"
			apply := func() {
				switch path {
				case "status":
					converted := types.HunterInfo{ID: h.HunterId, CounterEpoch: "source"}
					types.SetHunterAdmissionDiagnostics(&converted, h.Stats)
					m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: owner, ProcessorID: "root-id", Hunters: []components.HunterInfo{converted}})
				case "join":
					message := nodeJoin("root-id", "edge")
					message.Update.GetHunterConnected().Hunter = h
					m, _ = m.handleTopologyUpdateMsg(message)
				case "processor join":
					owner = "child"
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{h}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: owner, Topology: &management.ProcessorNode{Address: owner, ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{h}}})
				}
			}
			apply()
			h.Stats.MediaRules.DiagnosticCounters.CounterEpoch = "changed"
			got := m.connectionMgr.HuntersByProcessor[owner][0]
			require.Equal(t, "rules", got.MediaRules.DiagnosticCounters.CounterEpoch)
			require.Equal(t, "rules", got.LearnedRules.DiagnosticCounters.CounterEpoch)
			require.Equal(t, "metadata", got.MediaAdmission.MetadataCounters.CounterEpoch)
			require.EqualValues(t, 99, got.MediaRules.DiagnosticCounters.Version)

			require.Equal(t, "source", got.CounterEpoch)
			h.Stats.MediaRules = nil
			h.Stats.LearnedRules = nil
			h.Stats.RtpEbpf = nil
			apply()
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].MediaRules)
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].LearnedRules)
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].MediaAdmission)
		})
	}
}
