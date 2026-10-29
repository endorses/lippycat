//go:build tui || all

package components

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCallsDetailsRetainPreparedViewport(t *testing.T) {
	view := NewCallsView()
	view.SetCalls([]Call{{CallID: strings.Repeat("long-id", 40), State: CallStateEnded}})
	view.PrepareDetails(48, 12)
	view.SetDetailsScrollOffset(5)
	before := view.detailsViewport

	view.PrepareDetails(48, 12)
	require.Equal(t, before, view.detailsViewport)
	view.PrepareDetails(0, 0)
	view.PrepareDetails(48, 12)
	require.Equal(t, before, view.detailsViewport)

	view.PrepareDetails(48, 14)
	require.Equal(t, 5, view.detailsViewport.YOffset)
	view.PrepareDetails(48, 100)
	require.Zero(t, view.detailsViewport.YOffset, "growing the viewport clamps scrolling")
}

func TestCallsDetailsRefreshMutatedCallsAndSelection(t *testing.T) {
	view := NewCallsView()
	calls := []Call{{CallID: "first", SDPEndpoints: []string{"old:1000"}}, {CallID: "second"}}
	view.SetCalls(calls)
	view.SetSelected(0)
	view.PrepareDetails(48, 12)
	view.SetDetailsScrollOffset(2)

	// SetCalls can receive the same backing storage with changed metrics/content.
	calls[0].SDPEndpoints[0] = "new:2000"
	calls[0].MOS = 4.2
	view.SetCalls(calls)
	view.PrepareDetails(48, 12)
	require.Equal(t, 2, view.detailsViewport.YOffset)
	view.ScrollDetailsToTop()
	view.PrepareDetails(48, 100)
	content := ansi.Strip(view.detailsViewport.View())
	require.Contains(t, content, "new:2000")
	require.Contains(t, content, "Quality (MOS): 4.2")
	require.NotContains(t, content, "old:1000")

	view.PrepareDetails(48, 12)
	view.SetDetailsScrollOffset(2)
	view.SetSelected(1)
	view.PrepareDetails(48, 12)
	require.Zero(t, view.detailsViewport.YOffset)
	require.Contains(t, ansi.Strip(view.detailsViewport.View()), "Call-ID: second")
	view.SetCalls(nil)
	view.PrepareDetails(48, 12)
	require.False(t, view.detailsPrepared)
	require.Empty(t, view.lastSelectedCallID)
}

func TestCallsDetailsInvalidateThemeGeometryAndCorrelation(t *testing.T) {
	view := NewCallsView()
	view.SetCalls([]Call{{CallID: strings.Repeat("call", 20)}})
	view.PrepareDetails(48, 12)
	view.SetDetailsScrollOffset(2)
	view.SetTheme(view.theme)
	require.False(t, view.detailsDirty, "unchanged theme preserves prepared details")
	theme := view.theme
	theme.InfoColor = lipgloss.Color("#112233")
	view.SetTheme(theme)
	require.True(t, view.detailsDirty)
	view.PrepareDetails(48, 12)
	require.False(t, view.detailsDirty)
	require.Equal(t, 2, view.detailsViewport.YOffset)

	view.PrepareDetails(28, 12)
	require.Equal(t, 2, view.detailsViewport.YOffset)
	_, _, contentWidth, _ := DetailPaneGeometry(28, 12)
	require.Equal(t, contentWidth, view.detailsViewport.Width)
	view.PrepareDetails(28, 10)
	require.True(t, view.detailsCompact)
	require.Equal(t, 2, view.detailsViewport.YOffset)

	view.SetCorrelatedCalls([]types.CorrelatedCallInfo{{Legs: []types.CallLegInfo{{CallID: strings.Repeat("call", 20)}}}})
	view.PrepareDetails(48, 100)
	require.Contains(t, ansi.Strip(view.detailsViewport.View()), "Single leg call")
	view.PrepareDetails(48, 12)
	view.SetDetailsScrollOffset(2)
	view.ClearCorrelatedCalls()
	view.PrepareDetails(48, 12)
	require.Equal(t, 2, view.detailsViewport.YOffset)
	view.PrepareDetails(48, 100)
	require.NotContains(t, ansi.Strip(view.detailsViewport.View()), "Single leg call")
}

func TestCallsDetailsRefreshLiveDurationWithoutNewCalls(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, state := range []CallState{CallStateActive, CallStateRTPOnly} {
		view := NewCallsView()
		view.SetCalls([]Call{{CallID: "ongoing", State: state, StartTime: start}})
		view.prepareDetailsAt(48, 100, start.Add(3*time.Second))
		require.Contains(t, ansi.Strip(view.detailsViewport.View()), "Duration: 3s")
		before := view.detailsViewport
		view.prepareDetailsAt(48, 100, start.Add(3500*time.Millisecond))
		require.Equal(t, before, view.detailsViewport)
		view.prepareDetailsAt(48, 100, start.Add(4*time.Second))
		require.Contains(t, ansi.Strip(view.detailsViewport.View()), "Duration: 4s")
	}
}
