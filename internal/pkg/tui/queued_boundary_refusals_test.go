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

func TestQueuedBoundaryRefusalManualTopologyPathsReachNodesAndStatistics(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
			t.Run(path, func(t *testing.T) {
				m := nodeChangeModel()
				h := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{QueuedBoundaryRefusedPacketProducts: count, PrequeueBoundaryRefusedPacketProducts: count, NativeAnalysisLostOriginalRecords: count, SendErrorPacketProducts: proto.Uint64(3), CounterEpoch: "source", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}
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
				require.Equal(t, count != nil, nodes[0].QueuedBoundaryRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetQueuedBoundaryRefusedPacketProducts(), nodes[0].QueuedBoundaryRefusedPacketProducts)
				require.Equal(t, count != nil, nodes[0].PrequeueBoundaryRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetPrequeueBoundaryRefusedPacketProducts(), nodes[0].PrequeueBoundaryRefusedPacketProducts)
				require.Equal(t, count != nil, nodes[0].NativeAnalysisLostOriginalRecordsKnown)
				require.Equal(t, h.Stats.GetNativeAnalysisLostOriginalRecords(), nodes[0].NativeAnalysisLostOriginalRecords)
				s := m.uiState.StatisticsView.GetDistributedStats()
				require.Len(t, s.HunterContributions, 1)
				require.Equal(t, count != nil, s.HunterContributions[0].QueuedBoundaryRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetQueuedBoundaryRefusedPacketProducts(), s.HunterContributions[0].QueuedBoundaryRefusedPacketProducts)
				require.Equal(t, count != nil, s.HunterContributions[0].PrequeueBoundaryRefusedPacketProductsKnown)
				require.Equal(t, h.Stats.GetPrequeueBoundaryRefusedPacketProducts(), s.HunterContributions[0].PrequeueBoundaryRefusedPacketProducts)
				require.Equal(t, count != nil, s.HunterContributions[0].NativeAnalysisLostOriginalRecordsKnown)
				require.Equal(t, h.Stats.GetNativeAnalysisLostOriginalRecords(), s.HunterContributions[0].NativeAnalysisLostOriginalRecords)
				require.EqualValues(t, 3, s.HunterContributions[0].SendErrorPacketProducts)
				require.EqualValues(t, 7, s.TotalPacketsDropped)
				require.InDelta(t, 35, s.OverallDropRate, 1e-12)
			})
		}
	}
}

func TestQueuedBoundaryRefusalActualStatusCallbackReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	received := make(chan HunterStatusMsg, 1)
	// Reuse the real Bubble Tea message receiver from the send-error fixtures.
	program := tea.NewProgram(sendErrorCallbackModel{received}, tea.WithContext(ctx), tea.WithInput(nil), tea.WithOutput(io.Discard), tea.WithoutRenderer(), tea.WithoutSignalHandler())
	done := make(chan error, 1)
	go func() { _, err := program.Run(); done <- err }()
	h := []types.HunterInfo{{ID: "edge", ProcessorAddr: "root", QueuedBoundaryRefusedPacketProducts: 11, QueuedBoundaryRefusedPacketProductsKnown: true, NativeAnalysisLostOriginalRecords: 12, NativeAnalysisLostOriginalRecordsKnown: true, CounterEpoch: "source-a", CountersSaturated: proto.Bool(true)}}
	NewTUIEventHandler(program).OnHunterStatus(h, "root-id", management.ProcessorStatus_PROCESSOR_HEALTHY, "root", "")
	h[0].QueuedBoundaryRefusedPacketProducts = 19
	h[0].NativeAnalysisLostOriginalRecords = 21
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
	require.EqualValues(t, 11, msg.Hunters[0].QueuedBoundaryRefusedPacketProducts)
	require.EqualValues(t, 12, msg.Hunters[0].NativeAnalysisLostOriginalRecords)
	require.True(t, *msg.Hunters[0].CountersSaturated)
	m := nodeChangeModel()
	m, _ = m.handleHunterStatusMsg(msg)
	for _, next := range []types.HunterInfo{
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-b", QueuedBoundaryRefusedPacketProductsKnown: true, NativeAnalysisLostOriginalRecordsKnown: true},
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-c"},
		{ID: "edge", ProcessorAddr: "root", StatsUnavailable: true},
	} {
		m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: "root", Hunters: []types.HunterInfo{next}})
		nodes := m.uiState.NodesView.GetHuntersForProcessor("root")
		require.Equal(t, next.QueuedBoundaryRefusedPacketProductsKnown, nodes[0].QueuedBoundaryRefusedPacketProductsKnown)
		require.Zero(t, nodes[0].QueuedBoundaryRefusedPacketProducts)
		require.Equal(t, next.NativeAnalysisLostOriginalRecordsKnown, nodes[0].NativeAnalysisLostOriginalRecordsKnown)
		require.Zero(t, nodes[0].NativeAnalysisLostOriginalRecords)
		require.Equal(t, next.CounterEpoch, nodes[0].CounterEpoch)
		s := m.uiState.StatisticsView.GetDistributedStats().HunterContributions
		require.Equal(t, next.QueuedBoundaryRefusedPacketProductsKnown, s[0].QueuedBoundaryRefusedPacketProductsKnown)
		require.Zero(t, s[0].QueuedBoundaryRefusedPacketProducts)
		require.Equal(t, next.NativeAnalysisLostOriginalRecordsKnown, s[0].NativeAnalysisLostOriginalRecordsKnown)
		require.Zero(t, s[0].NativeAnalysisLostOriginalRecords)
	}
}
