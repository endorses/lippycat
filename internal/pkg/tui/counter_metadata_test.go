//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTopologyCounterMetadataPreservesUnknownAndOwnsReportedValues(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			m := nodeChangeModel()
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CounterEpoch: "opaque-lifetime", CountersSaturated: saturated}}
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
			got := m.connectionMgr.HuntersByProcessor[owner][0]
			require.Equal(t, "opaque-lifetime", got.CounterEpoch, path)
			require.Equal(t, saturated, got.CountersSaturated, path)
			if saturated != nil {
				want := *saturated
				*saturated = !want
				require.Equal(t, want, *got.CountersSaturated, path)
			}
		}
	}
}
