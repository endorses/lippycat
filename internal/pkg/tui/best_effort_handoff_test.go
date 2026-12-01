//go:build tui || all

package tui

import (
	"context"
	"io"
	"math"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawDestinationRefusalAndBestEffortHandoffTopologyReachesNodesAndStatistics(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
			t.Run(path, func(t *testing.T) {
				m := nodeChangeModel()
				h := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{BestEffortHandedOffPacketProducts: count, SendErrorPacketProducts: proto.Uint64(3), CounterEpoch: "source", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}
				h.Stats.RawDestinationRefusedPacketProducts = count
				h.Stats.CaptureQueueDestinationRefusedPacketProducts = count
				h.Stats.CaptureQueueShutdownRefusedPacketProducts = count
				owner := "root"
				switch path {
				case "join":
					msg := nodeJoin("root-id", "edge")
					msg.Update.GetHunterConnected().Hunter = h
					m, _ = m.handleTopologyUpdateMsg(msg)
				case "processor join":
					owner = "child"
					m, _ = m.handleTopologyUpdateMsg(TopologyUpdateMsg{ProcessorAddr: "root", Update: &management.TopologyUpdate{ProcessorId: "root-id", UpdateType: management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED, Event: &management.TopologyUpdate_ProcessorConnected{ProcessorConnected: &management.ProcessorConnectedEvent{Processor: &management.ProcessorNode{Address: owner, ProcessorId: "child-id", Hunters: []*management.ConnectedHunter{h}}}}}})
				case "snapshot":
					m, _ = m.handleTopologyReceivedMsg(TopologyReceivedMsg{Address: "root", Topology: &management.ProcessorNode{Address: "root", ProcessorId: "root-id", Hunters: []*management.ConnectedHunter{h}}})
				}
				nodes := m.uiState.NodesView.GetHuntersForProcessor(owner)
				require.Len(t, nodes, 1)
				require.Equal(t, count != nil, nodes[0].BestEffortHandedOffPacketProductsKnown)
				require.Equal(t, h.Stats.GetBestEffortHandedOffPacketProducts(), nodes[0].BestEffortHandedOffPacketProducts)
				require.Equal(t, count != nil, nodes[0].RawDestinationRefusedPacketProductsKnown)
				require.Equal(t, count != nil, nodes[0].CaptureQueueDestinationRefusedPacketProductsKnown)
				require.Equal(t, count != nil, nodes[0].CaptureQueueShutdownRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetRawDestinationRefusedPacketProducts(), nodes[0].RawDestinationRefusedPacketProducts)
				require.Equal(t, h.Stats.GetCaptureQueueDestinationRefusedPacketProducts(), nodes[0].CaptureQueueDestinationRefusedPacketProducts)
				require.Equal(t, h.Stats.GetCaptureQueueShutdownRefusedPacketProducts(), nodes[0].CaptureQueueShutdownRefusedPacketProducts)
				s := m.uiState.StatisticsView.GetDistributedStats()
				require.Len(t, s.HunterContributions, 1)
				require.Equal(t, count != nil, s.HunterContributions[0].BestEffortHandedOffPacketProductsKnown)
				require.Equal(t, h.Stats.GetBestEffortHandedOffPacketProducts(), s.HunterContributions[0].BestEffortHandedOffPacketProducts)
				require.Equal(t, count != nil, s.HunterContributions[0].RawDestinationRefusedPacketProductsKnown)
				require.Equal(t, count != nil, s.HunterContributions[0].CaptureQueueDestinationRefusedPacketProductsKnown)
				require.Equal(t, count != nil, s.HunterContributions[0].CaptureQueueShutdownRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetRawDestinationRefusedPacketProducts(), s.HunterContributions[0].RawDestinationRefusedPacketProducts)
				require.Equal(t, h.Stats.GetCaptureQueueDestinationRefusedPacketProducts(), s.HunterContributions[0].CaptureQueueDestinationRefusedPacketProducts)
				require.Equal(t, h.Stats.GetCaptureQueueShutdownRefusedPacketProducts(), s.HunterContributions[0].CaptureQueueShutdownRefusedPacketProducts)
				require.EqualValues(t, 3, s.HunterContributions[0].SendErrorPacketProducts)
				require.EqualValues(t, 7, s.TotalPacketsDropped)
				require.InDelta(t, 35, s.OverallDropRate, 1e-12)
			})
		}
	}
}

func TestRawDestinationRefusalAndBestEffortHandoffStatusCallbackReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	received := make(chan HunterStatusMsg, 1)
	// Reuse the real Bubble Tea message receiver from the send-error fixtures.
	program := tea.NewProgram(sendErrorCallbackModel{received}, tea.WithContext(ctx), tea.WithInput(nil), tea.WithOutput(io.Discard), tea.WithoutRenderer(), tea.WithoutSignalHandler())
	done := make(chan error, 1)
	go func() { _, err := program.Run(); done <- err }()
	h := []types.HunterInfo{{ID: "edge", ProcessorAddr: "root", BestEffortHandedOffPacketProducts: 11, BestEffortHandedOffPacketProductsKnown: true, CounterEpoch: "source-a", CountersSaturated: proto.Bool(true)}}
	h[0].RawDestinationRefusedPacketProducts = 12
	h[0].CaptureQueueDestinationRefusedPacketProducts = 12
	h[0].CaptureQueueShutdownRefusedPacketProducts = 12
	h[0].RawDestinationRefusedPacketProductsKnown = true
	h[0].CaptureQueueDestinationRefusedPacketProductsKnown = true
	h[0].CaptureQueueShutdownRefusedPacketProductsKnown = true
	NewTUIEventHandler(program).OnHunterStatus(h, "root-id", management.ProcessorStatus_PROCESSOR_HEALTHY, "root", "")
	h[0].BestEffortHandedOffPacketProducts = 19
	h[0].RawDestinationRefusedPacketProducts = 20
	h[0].CaptureQueueDestinationRefusedPacketProducts = 20
	h[0].CaptureQueueShutdownRefusedPacketProducts = 20
	*h[0].CountersSaturated = false
	var msg HunterStatusMsg
	select {
	case msg = <-received:
	case <-ctx.Done():
		t.Fatal("status callback was not received")
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("status callback program did not join")
	}
	require.EqualValues(t, 11, msg.Hunters[0].BestEffortHandedOffPacketProducts)
	require.EqualValues(t, 12, msg.Hunters[0].RawDestinationRefusedPacketProducts)
	require.EqualValues(t, 12, msg.Hunters[0].CaptureQueueDestinationRefusedPacketProducts)
	require.EqualValues(t, 12, msg.Hunters[0].CaptureQueueShutdownRefusedPacketProducts)
	require.True(t, *msg.Hunters[0].CountersSaturated)
	m := nodeChangeModel()
	m, _ = m.handleHunterStatusMsg(msg)
	for _, next := range []types.HunterInfo{
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-b", BestEffortHandedOffPacketProductsKnown: true, RawDestinationRefusedPacketProductsKnown: true},
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-c"},
		{ID: "edge", ProcessorAddr: "root", StatsUnavailable: true},
	} {
		m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: "root", Hunters: []types.HunterInfo{next}})
		nodes := m.uiState.NodesView.GetHuntersForProcessor("root")
		require.Equal(t, next.BestEffortHandedOffPacketProductsKnown, nodes[0].BestEffortHandedOffPacketProductsKnown)
		require.Zero(t, nodes[0].BestEffortHandedOffPacketProducts)
		require.Equal(t, next.RawDestinationRefusedPacketProductsKnown, nodes[0].RawDestinationRefusedPacketProductsKnown)
		require.Equal(t, next.CaptureQueueDestinationRefusedPacketProductsKnown, nodes[0].CaptureQueueDestinationRefusedPacketProductsKnown)
		require.Equal(t, next.CaptureQueueShutdownRefusedPacketProductsKnown, nodes[0].CaptureQueueShutdownRefusedPacketProductsKnown)
		require.Zero(t, nodes[0].RawDestinationRefusedPacketProducts)
		require.Zero(t, nodes[0].CaptureQueueDestinationRefusedPacketProducts)
		require.Zero(t, nodes[0].CaptureQueueShutdownRefusedPacketProducts)
		require.Equal(t, next.CounterEpoch, nodes[0].CounterEpoch)
		s := m.uiState.StatisticsView.GetDistributedStats().HunterContributions
		require.Equal(t, next.BestEffortHandedOffPacketProductsKnown, s[0].BestEffortHandedOffPacketProductsKnown)
		require.Zero(t, s[0].BestEffortHandedOffPacketProducts)
		require.Equal(t, next.RawDestinationRefusedPacketProductsKnown, s[0].RawDestinationRefusedPacketProductsKnown)
		require.Equal(t, next.CaptureQueueDestinationRefusedPacketProductsKnown, s[0].CaptureQueueDestinationRefusedPacketProductsKnown)
		require.Equal(t, next.CaptureQueueShutdownRefusedPacketProductsKnown, s[0].CaptureQueueShutdownRefusedPacketProductsKnown)
		require.Zero(t, s[0].RawDestinationRefusedPacketProducts)
		require.Zero(t, s[0].CaptureQueueDestinationRefusedPacketProducts)
		require.Zero(t, s[0].CaptureQueueShutdownRefusedPacketProducts)
	}
}
