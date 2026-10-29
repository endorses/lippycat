//go:build tui || all

package tui

import (
	"fmt"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func newPresentationTestModel(t *testing.T, capacity int) Model {
	t.Helper()
	m := NewModel(capacity, capacity, "", "", nil, false, true, "", true)
	t.Cleanup(m.Shutdown)
	m, _ = m.handleWindowSizeMsg(tea.WindowSizeMsg{Width: 140, Height: 40})
	return m
}

func updatePresentationModel(t *testing.T, m Model, msg tea.Msg) Model {
	t.Helper()
	next, _ := m.Update(msg)
	updated, ok := next.(Model)
	require.True(t, ok)
	return updated
}

func presentationTestPacket(index int) components.PacketDisplay {
	return components.PacketDisplay{
		Timestamp: time.Unix(int64(index+1), 0), NodeID: "hunter", Protocol: "UDP",
		SrcIP: "192.0.2.1", DstIP: "192.0.2.2", Length: 64, Info: fmt.Sprintf("packet-%d", index),
	}
}

func presentationTestCall(index int) CallUpdateMsg {
	return CallUpdateMsg{Calls: []types.CallInfo{{
		CallID: fmt.Sprintf("call-%d", index), State: "ACTIVE", Codec: "PCMU",
		Hunters: []string{"hunter"}, StartTime: time.Unix(int64(index+1), 0),
	}}}
}

func TestVisiblePresentationHiddenPacketsRetainAndCatchUpOnEntry(t *testing.T) {
	m := newPresentationTestModel(t, 3)
	m.uiState.ViewMode = "packets"
	m.uiState.Tabs.SetActive(3)
	for i := range 5 {
		m, _ = m.handlePacketMsg(PacketMsg{Packet: presentationTestPacket(i)})
		m.refreshVisiblePresentation(time.Now(), true)
	}
	require.Equal(t, 3, m.packetStore.PacketsCount)
	require.Zero(t, m.uiState.PacketList.Len(), "a hidden packet projection stays untouched")
	require.True(t, m.packetViewDirty)
	retained := m.packetStore.GetPacketsInOrder()
	require.Equal(t, "packet-2", retained[0].Info)
	require.Equal(t, "packet-4", retained[2].Info)

	m, _ = m.handleAltNumberKey("alt+1")
	require.Equal(t, retained, m.uiState.PacketList.GetPackets())
	require.False(t, m.packetViewDirty)
}

func TestVisiblePresentationCoalescesPacketArrivalsWithinCadence(t *testing.T) {
	m := newPresentationTestModel(t, 8)
	m.uiState.Tabs.SetActive(0)
	m.uiState.ViewMode = "packets"
	now := time.Now()
	m, _ = m.handlePacketMsg(PacketMsg{Packet: presentationTestPacket(0)})
	m.refreshVisiblePresentation(now, true)
	interval, _ := presentationRefreshPolicy(m.packetListUpdateInterval, GetBridgeStats().RecentDropRate)
	for i := 1; i <= 3; i++ {
		m, _ = m.handlePacketMsg(PacketMsg{Packet: presentationTestPacket(i)})
	}
	m.refreshVisiblePresentation(now.Add(interval/2), false)
	require.Equal(t, 4, m.packetStore.PacketsCount)
	require.Equal(t, 1, m.uiState.PacketList.Len())
	require.True(t, m.packetViewDirty)
	require.Equal(t, now, m.lastPacketListUpdate)

	m.refreshVisiblePresentation(now.Add(interval), false)
	require.Equal(t, 4, m.uiState.PacketList.Len())
	require.False(t, m.packetViewDirty)
	prepared := &m.uiState.PacketList.GetPackets()[0]
	m.refreshVisiblePresentation(now.Add(2*interval), false)
	require.Same(t, prepared, &m.uiState.PacketList.GetPackets()[0], "clean ticks reuse the prepared projection")
	require.Equal(t, now.Add(interval), m.lastPacketListUpdate)
}

func TestVisiblePresentationHiddenCallsRemainBoundedAndCatchUp(t *testing.T) {
	m := newPresentationTestModel(t, 3)
	m.uiState.Tabs.SetActive(3)
	m.uiState.ViewMode = "calls"
	for i := range 5 {
		m, _ = m.handleCallUpdateMsg(presentationTestCall(i))
		m.refreshVisiblePresentation(time.Now(), true)
	}
	require.Equal(t, 3, m.callStore.GetCallCount())
	require.Equal(t, 5, m.callStore.GetTotalCalls())
	require.Empty(t, m.uiState.CallsView.GetCalls())
	require.True(t, m.callViewDirty)
	require.True(t, m.callStatisticsDirty)
	m, _ = m.handleAltNumberKey("alt+1")
	require.Equal(t, m.callStore.GetCallsInOrder(), m.uiState.CallsView.GetCalls())
	require.False(t, m.callViewDirty)
	require.True(t, m.callStatisticsDirty, "displaying calls does not require Statistics derivation")
	m.uiState.StatisticsView.SetSelectedProtocol("VoIP (SIP/RTP)")
	m, _ = m.handleAltNumberKey("alt+3")
	require.False(t, m.callStatisticsDirty)
	require.True(t, m.uiState.StatisticsView.HasProtocolStats())
}

func TestVisiblePresentationProtocolResultsOnlyPrepareActiveSubview(t *testing.T) {
	m := newPresentationTestModel(t, 8)
	generation := m.backgroundProcessor.Generation()
	packet := presentationTestPacket(0)
	packet.DNSData = &types.DNSMetadata{QueryName: "example.org", QueryType: "A", TransactionID: 1}
	m = updatePresentationModel(t, m, DNSPacketResultMsg{Generation: generation, Packet: packet})
	packet.HTTPData = &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/"}
	packet.SrcPort, packet.DstPort = "1000", "80"
	m = updatePresentationModel(t, m, HTTPPacketResultMsg{Generation: generation, Packet: packet})
	packet.EmailData = &types.EmailMetadata{SessionID: "mail", MailFrom: "sender@example.org"}
	m = updatePresentationModel(t, m, EmailPacketResultMsg{Generation: generation, Packet: packet})
	require.Equal(t, 1, m.uiState.DNSQueriesView.Count())
	require.Equal(t, 1, m.uiState.HTTPView.Count())
	require.Equal(t, 1, m.uiState.EmailView.Count())
	require.Nil(t, m.uiState.DNSQueriesView.GetSelected())
	require.Nil(t, m.uiState.HTTPView.GetSelected())
	require.Nil(t, m.uiState.EmailView.GetSelected())

	m, _ = m.handleAltNumberKey("alt+1")
	m.setCaptureView("queries")
	require.Equal(t, "example.org", m.uiState.DNSQueriesView.GetSelected().Domain)
	require.False(t, m.uiState.DNSQueriesView.IsPresentationDirty())
	require.True(t, m.uiState.HTTPView.IsPresentationDirty())
	require.True(t, m.uiState.EmailView.IsPresentationDirty())
	m.setCaptureView("http")
	require.Equal(t, "/", m.uiState.HTTPView.GetSelected().Path)
	require.False(t, m.uiState.HTTPView.IsPresentationDirty())
	require.True(t, m.uiState.EmailView.IsPresentationDirty())
	m.setCaptureView("emails")
	require.Equal(t, "mail", m.uiState.EmailView.GetSelected().SessionID)
	require.False(t, m.uiState.EmailView.IsPresentationDirty())
}

func TestVisiblePresentationModalSuppressesRefreshAndDismissalCatchesUp(t *testing.T) {
	m := newPresentationTestModel(t, 8)
	m.uiState.Tabs.SetActive(0)
	m.uiState.ViewMode = "packets"
	m, _ = m.handlePacketMsg(PacketMsg{Packet: presentationTestPacket(0)})
	m.syncVisiblePresentationOnEntry()
	m.uiState.ProtocolSelector.Activate()
	m, _ = m.handlePacketMsg(PacketMsg{Packet: presentationTestPacket(1)})
	m.refreshVisiblePresentation(time.Now(), true)
	require.Equal(t, 2, m.packetStore.PacketsCount)
	require.Equal(t, 1, m.uiState.PacketList.Len())
	require.True(t, m.packetViewDirty)

	m = updatePresentationModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	require.False(t, m.uiState.ProtocolSelector.IsActive())
	require.Equal(t, 2, m.uiState.PacketList.Len())
	require.False(t, m.packetViewDirty)
}

func TestVisiblePresentationStatisticsInteractionAndResizePrepareImmediately(t *testing.T) {
	m := newPresentationTestModel(t, 8)
	m.statistics.TotalPackets = 10
	m.uiState.StatisticsView.SetStatistics(m.statistics)
	m, _ = m.handleAltNumberKey("alt+3")
	m = updatePresentationModel(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	require.Equal(t, components.SubViewDistributed, m.uiState.StatisticsView.GetSubView())
	require.Contains(t, ansi.Strip(m.uiState.StatisticsView.View()), "Distributed Mode Statistics")
	m = updatePresentationModel(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	require.NotContains(t, ansi.Strip(m.uiState.StatisticsView.View()), "Distributed Mode Statistics")

	m.statistics.TotalPackets = 456
	m.uiState.StatisticsView.SetStatistics(m.statistics)
	m = updatePresentationModel(t, m, tea.WindowSizeMsg{Width: 65, Height: 40})
	require.Contains(t, ansi.Strip(m.uiState.StatisticsView.View()), "Total Packets: 456")
}

func TestVisiblePresentationStatisticsMouseMotionDoesNotRefreshDirtyContent(t *testing.T) {
	m := newPresentationTestModel(t, 8)
	m.statistics.TotalPackets = 10
	m.uiState.StatisticsView.SetStatistics(m.statistics)
	m, _ = m.handleAltNumberKey("alt+3")
	prepared := m.uiState.StatisticsView.View()
	m.statistics.TotalPackets = 456
	m.uiState.StatisticsView.SetStatistics(m.statistics)
	for _, action := range []tea.MouseAction{tea.MouseActionMotion, tea.MouseActionRelease} {
		m = updatePresentationModel(t, m, tea.MouseMsg{X: 30, Y: 15, Action: action})
		require.Equal(t, prepared, m.uiState.StatisticsView.View(), "pointer movement must not trigger presentation work")
	}
}

func TestVisiblePresentationHiddenCallStatisticsFlushBeforeSlowSamples(t *testing.T) {
	for _, mode := range []string{"paused", "offline"} {
		t.Run(mode, func(t *testing.T) {
			m := newPresentationTestModel(t, 8)
			m.uiState.Tabs.SetActive(3)
			m.uiState.StatisticsView.SetSelectedProtocol("VoIP (SIP/RTP)")
			m, _ = m.handleCallUpdateMsg(presentationTestCall(0))
			require.True(t, m.callStatisticsDirty)
			if mode == "paused" {
				m.uiState.Capturing, m.uiState.Paused = true, true
			} else {
				m.offlineOpening = true
			}
			m = updatePresentationModel(t, m, TickMsg{Time: time.Now()})
			require.False(t, m.callStatisticsDirty, "slow metrics sampling must synchronize the latest call snapshot")
			require.True(t, m.uiState.StatisticsView.HasProtocolStats())
			require.Empty(t, m.uiState.CallsView.GetCalls(), "sampling must not prepare the hidden Calls list")
		})
	}
}

func TestVisiblePresentationFullAreaPacketInspectionDefersHiddenList(t *testing.T) {
	m := responsiveDetailModel(t, "packets", 80, 24)
	m.doFullPacketListRefresh(false)
	m = responsiveDetailKey(t, m, 'd')
	require.Equal(t, captureDetailsOnly, m.captureLayout().Mode)
	selected := responsiveSelected(m)
	packet := presentationTestPacket(5)
	packet.NodeID = "Local"
	m, _ = m.handlePacketMsg(PacketMsg{Packet: packet})
	m.refreshVisiblePresentation(time.Now(), true)
	require.Equal(t, 3, m.packetStore.PacketsCount)
	require.Equal(t, 2, m.uiState.PacketList.Len(), "inspection must defer the hidden list projection")
	require.True(t, m.packetViewDirty)
	require.Equal(t, selected, responsiveSelected(m))
	m = responsiveDetailKey(t, m, 'd')
	require.Equal(t, 3, m.uiState.PacketList.Len())
	require.False(t, m.packetViewDirty)
	require.Equal(t, packet.Info, responsiveSelected(m), "returning to the list restores following")
}
