//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTopologyConversionsOwnFragmentCaptureSnapshots(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, available := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/missing", true: "/reported"}[available], func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{}}
				if available {
					hunter.Stats.Fragments = &management.FragmentTelemetry{Version: 1, CaptureEpoch: "physical", Mode: "offline_final", Ipv4: &management.IPv4FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{OverlapConflict: 7}}, Ipv6: &management.IPv6FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{}}}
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
				got := m.connectionMgr.HuntersByProcessor[owner][0].Fragments
				require.True(t, proto.Equal(hunter.Stats.Fragments, got))
				if available {
					hunter.Stats.Fragments.Ipv4.RejectionReasons.OverlapConflict = 99
					require.EqualValues(t, 7, got.Ipv4.RejectionReasons.OverlapConflict)
				} else {
					require.Nil(t, got)
				}
			})
		}
	}
}
