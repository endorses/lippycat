//go:build tui || all

package tui

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTCPDiagnosticsTUIStatusAndAllTopologyPathsOwnAndClearMetadata(t *testing.T) {
	for _, path := range []string{"status", "join", "processor join", "snapshot"} {
		t.Run(path, func(t *testing.T) {
			m := nodeChangeModel()
			h := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CounterEpoch: "source", TcpCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "tcp"}, TcpOrphanControls: 7}}
			owner := "root"
			apply := func() {
				switch path {
				case "status":
					converted := types.HunterInfo{ID: h.HunterId, CounterEpoch: "source"}
					types.SetHunterTCPDiagnostics(&converted, h.Stats)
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
			h.Stats.TcpCounters.CounterEpoch = "changed"
			got := m.connectionMgr.HuntersByProcessor[owner][0]
			require.Equal(t, "tcp", got.TCPCounters.CounterEpoch)
			require.EqualValues(t, 99, got.TCPCounters.Version)
			require.EqualValues(t, 7, got.TCPOrphanControls)
			require.Equal(t, "source", got.CounterEpoch)
			h.Stats.TcpCounters = nil
			apply()
			require.Nil(t, m.connectionMgr.HuntersByProcessor[owner][0].TCPCounters)
		})
	}
}

func TestTUISIPStageFinalSampleFollowsParkedSameStagePublication(t *testing.T) {
	ResetBridgeStats()
	t.Cleanup(ResetBridgeStats)
	stage := newTUISIPReassemblyStage(NewCallTracker(), nil)
	t.Cleanup(stage.close)
	stage.diagnostics.Add(tcpsipcount.OrphanControls, 1)
	entered, release, published := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	go func() {
		defer close(published)
		withCurrentTUISIPStage(stage, func() {
			sample := scopedTCPDiagnostics(stage.diagnostics.Snapshot())
			close(entered)
			<-release
			bridgeTCPDiagnostics.value = sample
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("publication did not enter the current-stage boundary")
	}
	stage.diagnostics.Add(tcpsipcount.OrphanControls, 1)
	closed := make(chan struct{})
	go func() { stage.close(); close(closed) }()
	resume()
	select {
	case <-published:
	case <-time.After(5 * time.Second):
		t.Fatal("parked publisher did not finish")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("final publication did not join the preceding sample")
	}
	require.EqualValues(t, 2, GetBridgeStats().TCPDiagnostics.OrphanControls)
	stage.publishStats()
	require.EqualValues(t, 2, GetBridgeStats().TCPDiagnostics.OrphanControls)
}

func TestTUISIPStageScopedDiagnosticsSurvivePublishAndFenceRetiredStage(t *testing.T) {
	ResetBridgeStats()
	t.Cleanup(ResetBridgeStats)
	wasVoIP := IsVoIPModeEnabled()
	SetVoIPModeEnabled(true)
	t.Cleanup(func() { SetVoIPModeEnabled(wasVoIP) })
	first := newTUISIPReassemblyStage(NewCallTracker(), nil)
	t.Cleanup(first.close)
	firstEpoch := first.diagnostics.Snapshot().CounterEpoch
	require.NotEmpty(t, firstEpoch)
	data := goldenTCPPacket(t, 34000, 5060, nil) // A real ACK without an owning stream.
	for i := 1; i <= 2; i++ {
		env := &pipeline.PacketEnvelope{Data: data, LinkType: layers.LinkTypeEthernet, CaptureTime: time.Unix(100, 0), CaptureLength: len(data), OriginalLength: len(data), Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture}}
		first.process(env)
		got := GetBridgeStats().TCPDiagnostics
		require.Equal(t, firstEpoch, got.Counters.CounterEpoch)
		require.EqualValues(t, i, got.OrphanControls, "the factory must use the stage owner before processing")
	}
	other := tcpsipcount.New()
	other.Add(tcpsipcount.OrphanControls, 9)
	before := other.Snapshot()
	// Exercise the actual TUI capture reset path without opening a new reader.
	m := NewModel(8, 8, "", "", nil, false, false, "", false)
	m, _ = m.handleRestartCaptureMsg(components.RestartCaptureMsg{Mode: components.CaptureModeRemote, BufferSize: 8})
	require.Equal(t, before, other.Snapshot(), "reset cannot mutate another diagnostic owner")
	require.EqualValues(t, 2, first.diagnostics.Snapshot().OrphanControls)
	require.Nil(t, GetBridgeStats().TCPDiagnostics.Counters)
	first.publishStats()
	require.Nil(t, GetBridgeStats().TCPDiagnostics.Counters, "a reset invalidates old publication")
	second := newTUISIPReassemblyStage(NewCallTracker(), nil)
	t.Cleanup(second.close)
	secondEpoch := second.diagnostics.Snapshot().CounterEpoch
	require.NotEqual(t, firstEpoch, secondEpoch)
	second.diagnostics.Add(tcpsipcount.RearmKeepaliveChunks, 3)
	second.publishStats()
	got := GetBridgeStats().TCPDiagnostics
	require.Equal(t, secondEpoch, got.Counters.CounterEpoch)
	require.EqualValues(t, 3, got.RearmKeepaliveChunks)
	require.Zero(t, got.OrphanControls)
	first.diagnostics.Add(tcpsipcount.OrphanControls, 1)
	first.close() // Its final publish must not replace the new owner.
	require.Equal(t, got, GetBridgeStats().TCPDiagnostics)
	m.updateBridgeStats()
	got.Counters.CounterEpoch = "caller-mutated"
	require.Equal(t, secondEpoch, GetBridgeStats().TCPDiagnostics.Counters.CounterEpoch)
}
