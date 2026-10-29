//go:build tui || all

package tui

import "time"

// capturePresentationVisible excludes full-screen layers while keeping their
// underlying capture, retention, and inspection state alive.
func (m Model) capturePresentationVisible() bool {
	return m.uiState.Tabs.GetActive() == 0 && m.presentationLayerVisible()
}

func (m Model) presentationLayerVisible() bool {
	return m.activeModal() == nil &&
		(m.uiState.DevConsole == nil || !m.uiState.DevConsole.IsVisible()) &&
		(m.textSelection == nil || !m.textSelectionAllowed())
}

func (m Model) packetDetailsVisible() bool {
	return m.capturePresentationVisible() && m.uiState.ViewMode == "packets" && m.captureLayout().Details.Width > 0
}

// syncCallStatistics preserves history sampling even when Statistics is hidden.
// The latest store snapshot is taken at most once per sample or visible refresh,
// rather than copied and sorted for every call delivery.
func (m *Model) syncCallStatistics() {
	if m.callStatisticsDirty {
		m.uiState.StatisticsView.UpdateVoIPCalls(m.callStore.GetCallsInOrder())
		m.callStatisticsDirty = false
	}
}

func (m *Model) syncCallView() {
	if !m.callViewDirty {
		return
	}
	if m.callStore.HasFilter() {
		m.uiState.CallsView.SetCalls(m.callStore.GetFilteredCalls())
	} else {
		m.uiState.CallsView.SetCalls(m.callStore.GetCallsInOrder())
	}
	m.callViewDirty = false
}

// refreshVisiblePresentation coalesces arrivals on ticks. Entry and explicit
// interaction bypass the cadence, just as they do for the Events view. Hidden
// projections stay dirty while their authoritative stores continue ingesting.
func (m *Model) refreshVisiblePresentation(now time.Time, immediate bool) {
	statsVisible := m.uiState.Tabs.GetActive() == 2 && m.presentationLayerVisible()
	m.uiState.StatisticsView.SetVisible(statsVisible)
	if statsVisible {
		m.syncCallStatistics()
		m.uiState.StatisticsView.PreparePresentation(immediate)
	}
	if m.uiState.Tabs.GetActive() == 1 && m.presentationLayerVisible() {
		interval, _ := presentationRefreshPolicy(m.packetListUpdateInterval, GetBridgeStats().RecentDropRate)
		if immediate || m.lastNodesPresentationUpdate.IsZero() || now.Sub(m.lastNodesPresentationUpdate) >= interval {
			m.uiState.NodesView.PreparePresentation()
			m.lastNodesPresentationUpdate = now
		}
	}
	if !m.capturePresentationVisible() {
		return
	}
	interval, suppressDetails := presentationRefreshPolicy(m.packetListUpdateInterval, GetBridgeStats().RecentDropRate)
	switch m.uiState.ViewMode {
	case "events":
		if immediate {
			m.syncEventsViewOnTabEntry()
		} else {
			m.refreshEventsView(now)
		}
	case "packets":
		if m.captureLayout().List.Width > 0 && (immediate || m.lastPacketListUpdate.IsZero() || now.Sub(m.lastPacketListUpdate) >= interval) {
			if m.packetViewDirty {
				m.updatePacketListIncremental()
				m.lastPacketListUpdate = now
			}
		}
		if m.packetDetailsVisible() && (immediate || (!suppressDetails && now.Sub(m.lastDetailsPanelUpdate) >= m.detailsPanelUpdateInterval)) {
			m.updateDetailsPanel()
			m.lastDetailsPanelUpdate = now
		}
	default:
		if !immediate && !m.lastCapturePresentationUpdate.IsZero() && now.Sub(m.lastCapturePresentationUpdate) < interval {
			return
		}
		switch m.uiState.ViewMode {
		case "calls":
			m.syncCallView()
		case "queries":
			m.uiState.DNSQueriesView.PreparePresentation()
		case "http":
			m.uiState.HTTPView.PreparePresentation()
		case "emails":
			m.uiState.EmailView.PreparePresentation()
		}
		m.lastCapturePresentationUpdate = now
	}
}

func (m *Model) syncVisiblePresentationOnEntry() {
	m.refreshVisiblePresentation(time.Now(), true)
}
