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

func TestSendErrorManualTopologyPathsReachNodesAndStatistics(t *testing.T) {
	for _, path := range []string{"join", "processor join", "snapshot"} {
		for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
			t.Run(path+"/"+map[bool]string{true: "reported", false: "legacy"}[count != nil], func(t *testing.T) {
				m := nodeChangeModel()
				h := &management.ConnectedHunter{HunterId: "edge", SourceStatsReported: proto.Bool(true), Stats: &management.HunterStats{SendErrorPacketProducts: count, CounterEpoch: "source", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7, TransportLosses: 3}}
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
				require.Equal(t, count != nil, nodes[0].SendErrorPacketProductsKnown)
				require.Equal(t, h.Stats.GetSendErrorPacketProducts(), nodes[0].SendErrorPacketProducts)
				s := m.uiState.StatisticsView.GetDistributedStats()
				require.Len(t, s.HunterContributions, 1)
				require.Equal(t, count != nil, s.HunterContributions[0].SendErrorPacketProductsKnown)
				require.Equal(t, h.Stats.GetSendErrorPacketProducts(), s.HunterContributions[0].SendErrorPacketProducts)
				require.EqualValues(t, 7, s.TotalPacketsDropped)
				require.InDelta(t, 35, s.OverallDropRate, 1e-12)
				require.EqualValues(t, 3, nodes[0].TransportLosses)
			})
		}
	}
}

type sendErrorCallbackModel struct{ received chan HunterStatusMsg }

func (m sendErrorCallbackModel) Init() tea.Cmd { return nil }
func (m sendErrorCallbackModel) View() string  { return "" }
func (m sendErrorCallbackModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if status, ok := message.(HunterStatusMsg); ok {
		m.received <- status
		return m, tea.Quit
	}
	return m, nil
}

func TestSendErrorActualStatusCallbackAndReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	received := make(chan HunterStatusMsg, 1)
	program := tea.NewProgram(sendErrorCallbackModel{received}, tea.WithContext(ctx), tea.WithInput(nil), tea.WithOutput(io.Discard), tea.WithoutRenderer(), tea.WithoutSignalHandler())
	done := make(chan error, 1)
	go func() { _, err := program.Run(); done <- err }()
	hunters := []types.HunterInfo{{ID: "edge", ProcessorAddr: "root", SendErrorPacketProducts: 11, SendErrorPacketProductsKnown: true, CounterEpoch: "source-a", CountersSaturated: proto.Bool(false), PacketsCaptured: 20, PacketsDropped: 7}}
	NewTUIEventHandler(program).OnHunterStatus(hunters, "root-id", management.ProcessorStatus_PROCESSOR_HEALTHY, "root", "")
	hunters[0].SendErrorPacketProducts = 99
	*hunters[0].CountersSaturated = true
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
	require.EqualValues(t, 11, msg.Hunters[0].SendErrorPacketProducts)
	require.False(t, *msg.Hunters[0].CountersSaturated)
	m := nodeChangeModel()
	m, _ = m.handleHunterStatusMsg(msg)
	for _, replacement := range []types.HunterInfo{
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-b", SendErrorPacketProductsKnown: true},
		{ID: "edge", ProcessorAddr: "root", CounterEpoch: "source-c"},
		{ID: "edge", ProcessorAddr: "root", StatsUnavailable: true},
	} {
		m, _ = m.handleHunterStatusMsg(HunterStatusMsg{ProcessorAddr: "root", Hunters: []types.HunterInfo{replacement}})
		got := m.uiState.NodesView.GetHuntersForProcessor("root")
		require.Len(t, got, 1)
		require.Equal(t, replacement.SendErrorPacketProductsKnown, got[0].SendErrorPacketProductsKnown)
		require.Zero(t, got[0].SendErrorPacketProducts)
		require.Equal(t, replacement.CounterEpoch, got[0].CounterEpoch)
		s := m.uiState.StatisticsView.GetDistributedStats().HunterContributions
		require.Len(t, s, 1)
		require.Equal(t, replacement.SendErrorPacketProductsKnown, s[0].SendErrorPacketProductsKnown)
		require.Zero(t, s[0].SendErrorPacketProducts)
	}
}
