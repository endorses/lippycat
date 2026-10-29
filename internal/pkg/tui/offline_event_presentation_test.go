//go:build tui || all

package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func readyOfflineEventPresentation(t *testing.T) Model {
	t.Helper()
	m := readyCompleteOfflineEvents(t, 257)
	m.uiState.Height = 20
	m.uiState.EventShowDetails = true
	m.prepareCaptureLayout()
	m = loadCompleteOfflineEvents(t, m)
	m.uiState.EventsView.SetDetailsScrollOffset(5)
	_, _, offset := m.uiState.EventsView.DetailsScrollState()
	require.Equal(t, 5, offset)
	return m
}

func TestOfflineEventPresentationModalDefersLayoutAndRestoresScrollOnce(t *testing.T) {
	m := readyOfflineEventPresentation(t)
	s := m.offlineEventBrowse
	// Request a larger page for the same selected event. Preparing its loading
	// state clears the old viewport before the completion arrives under a modal.
	m.uiState.EventsView.SetSize(180, 100)
	load := m.syncOfflineEventBrowser()
	require.NotNil(t, load)
	m.prepareEventsViewLayout()
	_, _, offset := m.uiState.EventsView.DetailsScrollState()
	require.Zero(t, offset)
	require.Equal(t, 5, s.detailScroll)
	m.uiState.ProtocolSelector.Activate()
	m.uiState.ProtocolSelector.SetSize(m.uiState.Width, m.uiState.Height)
	result := load().(offlineEventBrowseMsg)
	require.NoError(t, result.result.err)
	updated, _ := m.Update(result)
	m = updated.(Model)
	require.Same(t, result.result, s.current)
	require.NotEmpty(t, s.current.items)
	require.NotEmpty(t, s.current.page.Rows)
	require.True(t, s.detailPending)
	require.Nil(t, m.offlineRelated, "covered results must not start a related-packet scan")
	require.Equal(t, 5, s.detailScroll)
	total, _, offset := m.uiState.EventsView.DetailsScrollState()
	require.LessOrEqual(t, total, 1, "covered details remain unformatted")
	require.Zero(t, offset)

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	require.False(t, m.uiState.ProtocolSelector.IsActive())
	require.False(t, s.detailPending)
	_, _, offset = m.uiState.EventsView.DetailsScrollState()
	require.Equal(t, 5, offset)
	selected, ok := m.uiState.EventsView.DetailSelection()
	require.True(t, ok)
	require.EqualValues(t, 1, selected.ArrivalSequence)

	m.uiState.EventsView.SetDetailsScrollOffset(3)
	updated, _ = m.Update(TickMsg{})
	m = updated.(Model)
	_, _, offset = m.uiState.EventsView.DetailsScrollState()
	require.Equal(t, 3, offset, "later preparation must not reapply the saved offset")
	dataset := m.offlineEvents()
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
	require.Empty(t, s.current.page.Rows)
	require.Empty(t, s.current.items)
}

func TestOfflineEventPresentationHiddenDetailsPreserveSavedScrollAcrossRelease(t *testing.T) {
	m := readyOfflineEventPresentation(t)
	s := m.offlineEventBrowse
	for range 2 {
		m.uiState.ViewMode = "packets"
		cleanup := m.syncOfflineEventBrowser()
		require.NotNil(t, cleanup)
		require.NoError(t, cleanup().(offlineCleanupMsg).err)
		require.Nil(t, s.current)
		require.Equal(t, 5, s.detailScroll)
		// A released selection has no content, even if its previous viewport
		// geometry is prepared while its next page is still loading.
		m.uiState.EventsView.PrepareDetails(80, 8)
		m.uiState.ViewMode = "events"
		m.uiState.EventShowDetails = false
		m = loadCompleteOfflineEvents(t, m)
		require.True(t, s.detailPending)
		require.Equal(t, 5, s.detailScroll)
		total, _, offset := m.uiState.EventsView.DetailsScrollState()
		require.LessOrEqual(t, total, 1)
		require.Zero(t, offset)
	}
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = updated.(Model)
	require.True(t, m.uiState.EventShowDetails)
	require.False(t, s.detailPending)
	_, _, offset := m.uiState.EventsView.DetailsScrollState()
	require.Equal(t, 5, offset, "opening the detail pane restores the retained event's position")
	dataset := m.offlineEvents()
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
}

func TestOfflineEventPresentationModalRetainsPageAndSuppressesNewReads(t *testing.T) {
	m := readyOfflineEventPresentation(t)
	s := m.offlineEventBrowse
	current, request := s.current, s.request
	usage := m.offlineEvents().Resources()
	m.uiState.ProtocolSelector.Activate()
	m.uiState.ProtocolSelector.SetSize(m.uiState.Width, m.uiState.Height)
	m.uiState.EventsView.SetLogicalCursor(200)
	updated, _ := m.Update(TickMsg{})
	m = updated.(Model)
	require.Equal(t, request, s.request)
	require.Same(t, current, s.current)
	require.NotEmpty(t, current.page.Rows)
	require.NotEmpty(t, current.items)
	require.Equal(t, usage, m.offlineEvents().Resources())
	require.Nil(t, m.syncOfflineEventBrowser())

	// Leaving the tab still releases the page even while the modal covers it.
	m.uiState.Tabs.SetActive(1)
	cleanup := m.syncOfflineEventBrowser()
	require.NotNil(t, cleanup)
	require.NoError(t, cleanup().(offlineCleanupMsg).err)
	require.Nil(t, s.current)
	require.Empty(t, current.page.Rows)
	require.Empty(t, current.items)
	dataset := m.offlineEvents()
	require.NoError(t, m.CloseOffline())
	require.Equal(t, offline.ResourceUsage{}, dataset.Resources())
}
