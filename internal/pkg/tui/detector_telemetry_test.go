//go:build tui || all

package tui

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestTopologyConversionsDetachOptionalDetectorDiagnostics(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, available := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/missing", true: "/reported"}[available], func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{}}
				if available {
					hunter.Stats.Detector = &management.DetectorTelemetry{FlowEntries: 7, SipIpPairPressureEpisodes: proto.Uint64(11)}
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
				got := m.connectionMgr.HuntersByProcessor[owner][0].Detector
				require.True(t, proto.Equal(hunter.Stats.Detector, got))
				if available {
					require.NotSame(t, hunter.Stats.Detector, got)
					hunter.Stats.Detector.FlowEntries = 99
					require.EqualValues(t, 7, got.FlowEntries)
				} else {
					require.Nil(t, got)
				}
			})
		}
	}
}
