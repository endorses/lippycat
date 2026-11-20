//go:build tui || all

package tui

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTopologyConversionsPreserveSelectionRevalidationAndAvailability(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, state := range []string{"reported", "zero", "legacy", "unavailable"} {
			t.Run(path+"/"+state, func(t *testing.T) {
				m := nodeChangeModel()
				hunter := &management.ConnectedHunter{HunterId: "edge"}
				if state != "unavailable" {
					hunter.Stats = &management.HunterStats{}
				}
				if state == "reported" {
					hunter.Stats = &management.HunterStats{CaptureLosses: 11, AnalysisLosses: 12, QueueLosses: 13, UnsupportedKindLosses: 14, TransportLosses: 15, SelectionRevalidationRejectedPacketProducts: proto.Uint64(7)}
				}
				if state == "zero" {
					hunter.Stats.SelectionRevalidationRejectedPacketProducts = proto.Uint64(0)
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
				require.Equal(t, state == "unavailable", got.StatsUnavailable)
				require.Equal(t, state == "reported" || state == "zero", got.SelectionRevalidationRejectedPacketProductsKnown)
				if state == "reported" {
					require.EqualValues(t, 7, got.SelectionRevalidationRejectedPacketProducts)
				} else {
					require.Zero(t, got.SelectionRevalidationRejectedPacketProducts)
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

func TestSelectionRevalidationCurrentStatusLegacyReplacement(t *testing.T) {
	m := nodeChangeModel()
	reported := components.HunterInfo{ID: "edge", ProcessorAddr: "root", CounterEpoch: "epoch-a", SelectionRevalidationRejectedPacketProducts: 7, SelectionRevalidationRejectedPacketProductsKnown: true, PacketsDropped: 10}
	m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: "root", ProcessorID: "root-id", Hunters: []components.HunterInfo{reported}})
	require.True(t, m.connectionMgr.HuntersByProcessor["root"][0].SelectionRevalidationRejectedPacketProductsKnown)
	reported.CounterEpoch = "epoch-b"
	reported.SelectionRevalidationRejectedPacketProducts = 0
	reported.SelectionRevalidationRejectedPacketProductsKnown = false
	m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: "root", ProcessorID: "root-id", Hunters: []components.HunterInfo{reported}})
	got := m.connectionMgr.HuntersByProcessor["root"][0]
	require.False(t, got.SelectionRevalidationRejectedPacketProductsKnown)
	require.Zero(t, got.SelectionRevalidationRejectedPacketProducts)
	require.Equal(t, "epoch-b", got.CounterEpoch)
	require.EqualValues(t, 10, got.PacketsDropped)
}
