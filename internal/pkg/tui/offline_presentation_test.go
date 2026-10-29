//go:build tui || all

package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func TestOfflinePresentationHiddenDetailsCatchUpOnOpen(t *testing.T) {
	m := readyOfflineBrowser(t)
	m.uiState.Height = 20
	m.prepareViewChrome()
	m.uiState.DetailsPanel.SetSize(80, 8)
	m = loadOfflineBrowser(t, m)
	s := m.offlineBrowse
	pin := s.current.detail
	require.NotNil(t, pin)
	require.NotEmpty(t, pin.Value.Packet.RawData)
	require.NotEmpty(t, s.current.page.Rows)
	require.True(t, s.detailPending)
	usage := m.offlineSession.Dataset.Resources()
	require.Positive(t, usage.PinnedBytes)
	require.LessOrEqual(t, usage.CachedBytes+usage.PinnedBytes+usage.PrefetchBytes+usage.InFlightBytes, m.offlineInstalled.Limits.CacheBytes)
	total, _, _ := m.uiState.DetailsPanel.ScrollState()
	require.LessOrEqual(t, total, 1, "hidden details must not prepare packet or hex content")
	require.NotContains(t, ansi.Strip(m.uiState.DetailsPanel.View(false)), "Timestamp:")
	timestamp := pin.Value.Packet.Timestamp.Format("2006-01-02 15:04:05.000000")

	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = updated.(Model)
	if s.current.detail == nil {
		// Opening the split can change the list's wrapped header and page size.
		m = completeOfflinePresentationRead(t, m)
	}
	require.True(t, m.uiState.ShowDetails)
	require.False(t, s.detailPending)
	require.Equal(t, offline.PacketID(0), s.current.detail.Value.ID)
	content := ansi.Strip(m.uiState.DetailsPanel.View(false))
	require.Contains(t, content, "Timestamp:")
	require.Contains(t, content, timestamp)

	// Once presented, ordinary ticks must preserve the user's reading position.
	m.uiState.DetailsPanel.SetScrollOffset(5)
	updated, _ = m.Update(TickMsg{})
	m = updated.(Model)
	_, _, offset := m.uiState.DetailsPanel.ScrollState()
	require.Equal(t, 5, offset)
	dataset := m.offlineSession.Dataset
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
	require.Nil(t, s.current.detail)
	require.Empty(t, s.current.page.Rows)
}

func completeOfflinePresentationRead(t *testing.T, m Model) Model {
	t.Helper()
	s := m.offlineBrowse
	<-s.owner.done
	s.owner.mu.Lock()
	var result *offlineBrowseResult
	for pending := range s.owner.results {
		if pending.token.Request == s.request {
			result = pending
		}
	}
	s.owner.mu.Unlock()
	require.NotNil(t, result)
	require.NoError(t, result.err)
	updated, _ := m.Update(offlineBrowseMsg{s.owner, result})
	return updated.(Model)
}

func TestOfflinePresentationModalSuppressesNewRequestsWithoutReleasingPin(t *testing.T) {
	m := loadOfflineBrowser(t, readyOfflineBrowser(t))
	s := m.offlineBrowse
	pin := s.current.detail
	request := s.request
	usage := m.offlineSession.Dataset.Resources()
	m.uiState.ProtocolSelector.Activate()
	m.uiState.ProtocolSelector.SetSize(m.uiState.Width, m.uiState.Height)
	// A changed cursor would ordinarily request a new detail pin.
	m.uiState.PacketList.SetLogicalCursor(1)
	updated, _ := m.Update(TickMsg{})
	m = updated.(Model)
	require.Equal(t, request, s.request)
	require.Same(t, pin, s.current.detail)
	require.NotEmpty(t, pin.Value.Packet.RawData)
	require.NotEmpty(t, s.current.page.Rows)
	require.Equal(t, usage, m.offlineSession.Dataset.Resources())
	require.Nil(t, m.syncOfflineBrowser())
	dataset := m.offlineSession.Dataset
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
	require.Empty(t, pin.Value.Packet.RawData)
}

func TestOfflinePresentationResultUnderModalDefersDetailsUntilDismissal(t *testing.T) {
	m := readyOfflineBrowser(t)
	m.uiState.ShowDetails = true
	m.prepareCaptureLayout()
	load := m.syncOfflineBrowser()
	require.NotNil(t, load)
	m.uiState.ProtocolSelector.Activate()
	m.uiState.ProtocolSelector.SetSize(m.uiState.Width, m.uiState.Height)
	result := load().(offlineBrowseMsg)
	require.NoError(t, result.result.err)
	updated, _ := m.Update(result)
	m = updated.(Model)
	s := m.offlineBrowse
	pin := s.current.detail
	require.NotNil(t, pin)
	require.NotEmpty(t, pin.Value.Packet.RawData)
	require.NotEmpty(t, s.current.page.Rows)
	require.True(t, s.detailPending)
	total, _, _ := m.uiState.DetailsPanel.ScrollState()
	require.LessOrEqual(t, total, 1, "an async result may retain its leases without formatting hidden details")
	require.NotContains(t, ansi.Strip(m.uiState.DetailsPanel.View(false)), "Timestamp:")
	request := s.request

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	require.False(t, m.uiState.ProtocolSelector.IsActive())
	require.False(t, s.detailPending)
	require.Equal(t, request, s.request)
	require.Same(t, pin, s.current.detail)
	require.Contains(t, ansi.Strip(m.uiState.DetailsPanel.View(false)), pin.Value.Packet.Timestamp.Format("2006-01-02 15:04:05.000000"))
	dataset := m.offlineSession.Dataset
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
	require.Nil(t, s.current.detail)
	require.Empty(t, s.current.page.Rows)
}

func TestOfflinePresentationPendingDetailDoesNotOverwriteSavedScroll(t *testing.T) {
	m := readyOfflineBrowser(t)
	m.uiState.Height = 20
	m.uiState.ShowDetails = true
	m.prepareCaptureLayout()
	m = loadOfflineBrowser(t, m)
	m.uiState.DetailsPanel.SetSize(40, 8)
	m.uiState.DetailsPanel.SetScrollOffset(5)
	m.uiState.ViewMode = "events"
	cleanup := m.syncOfflineBrowser()
	require.NotNil(t, cleanup)
	cleanup()

	// Revisit the same packet with details closed, then leave again before its
	// retained pin has ever been presented. The blank viewport is not a new
	// reading position for that packet.
	m.uiState.ViewMode = "packets"
	m.uiState.ShowDetails = false
	m = loadOfflineBrowser(t, m)
	require.True(t, m.offlineBrowse.detailPending)
	m.uiState.ViewMode = "events"
	cleanup = m.syncOfflineBrowser()
	require.NotNil(t, cleanup)
	cleanup()
	m.uiState.ViewMode = "packets"
	m.uiState.ShowDetails = true
	m = loadOfflineBrowser(t, m)
	_, _, offset := m.uiState.DetailsPanel.ScrollState()
	require.Equal(t, 5, offset)
	require.NoError(t, m.CloseOffline())
}
