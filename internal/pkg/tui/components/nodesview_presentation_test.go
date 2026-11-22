//go:build tui || all

package components

import (
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodesHiddenUpdatesDeferViewportFormatting(t *testing.T) {
	n := NewNodesView()
	n.SetSize(160, 30)
	n.PreparePresentation()
	before := n.viewport.View()
	n.SetProcessors([]ProcessorInfo{{Address: "example:5555", ConnectionState: ProcessorConnectionStateConnected}})
	n.AddHunter("example:5555", HunterInfo{ID: "edge-new", Hostname: "hidden-edge", ProcessorAddr: "example:5555"})
	n.AddHunter("example:5555", HunterInfo{ID: "edge-old", Hostname: "discard-edge", ProcessorAddr: "example:5555"})
	n.RemoveHunter("example:5555", "edge-old")
	n.UpdateProcessorStatus("example:5555", management.ProcessorStatus_PROCESSOR_HEALTHY)
	n.selectedProcessorAddr = "example:5555"
	n.UpdateMediaAdmission("example:5555", &management.MediaAdmissionStatus{Enabled: true, Scopes: []*management.MediaAdmissionScope{{Domain: 1, State: "enforcing"}}})
	assert.Equal(t, 1, n.GetProcessorCount())
	assert.Equal(t, 1, n.GetHunterCount())
	assert.Equal(t, management.ProcessorStatus_PROCESSOR_HEALTHY, n.processors[0].Status)
	require.NotNil(t, n.mediaAdmission["example:5555"])
	assert.Equal(t, before, n.viewport.View(), "source updates must not format the hidden viewport")
	assert.True(t, n.IsPresentationDirty())
	n.View()
	assert.Equal(t, before, n.viewport.View(), "rendering must not synchronize hidden state")
	assert.True(t, n.IsPresentationDirty())

	n.PreparePresentation()
	output := ansi.Strip(n.View())
	assert.Contains(t, output, "example:5555")
	assert.Contains(t, output, "hidden-edge")
	assert.NotContains(t, output, "discard-edge")
	// Per-owner diagnostics follow the overview and remain reachable in the
	// bounded viewport after hidden updates are synchronized.
	n.viewport.GotoBottom()
	assert.Contains(t, ansi.Strip(n.View()), "RTP admission domain 1: enforcing")
	assert.False(t, n.IsPresentationDirty())
	// renderContent recreates these maps; a clean preparation must leave them
	// untouched, so this sentinel distinguishes a no-op from reformatting.
	n.hunterLines[-100] = 123
	n.PreparePresentation()
	assert.Equal(t, 123, n.hunterLines[-100])
}

func TestNodesHiddenChangesExpireBeforeViewportCatchup(t *testing.T) {
	n, processors, now := changeViewFixture()
	before := n.viewport.View()
	key := nodesview.NodeKey{ProcessorAddr: processors[0].Address, HunterID: "hunter"}
	processors[0].Hunters[0].ActiveFilters += 13
	n.SetProcessors(processors)
	require.True(t, n.changeState[key].FiltersChanged)
	assert.Equal(t, before, n.viewport.View())
	*now = now.Add(time.Second)
	require.True(t, n.AdvanceChanges(*now))
	assert.False(t, n.changeState[key].FiltersChanged, "highlight expiry must continue while hidden")
	assert.Equal(t, before, n.viewport.View(), "expiry must defer viewport formatting")
	assert.True(t, n.IsPresentationDirty())
	n.PreparePresentation()
	output := ansi.Strip(n.View())
	assert.NotContains(t, output, "+13", "catchup must not replay an expired highlight")
	assert.Contains(t, output, "15")
	assert.False(t, n.IsPresentationDirty())
}

func TestNodesHiddenDimensionsAndNavigationPrepareOnEntry(t *testing.T) {
	n := NewNodesView()
	n.SetHuntersAndProcessors([]HunterInfo{{ID: "hunter", Hostname: "edge", ProcessorAddr: "processor"}}, []string{"processor"})
	n.SetSize(100, 15)
	assert.Empty(t, n.hunterLines, "initial dimensions must not format hidden data")
	n.SelectNext()
	assert.Equal(t, "processor", n.GetSelectedProcessorAddr(), "logical navigation remains current without presentation")
	n.SelectNext()
	require.NotNil(t, n.GetSelectedHunter())
	assert.Equal(t, "hunter", n.GetSelectedHunter().ID)
	assert.True(t, n.IsPresentationDirty())
	n.PreparePresentation()
	assert.GreaterOrEqual(t, n.selectedNodeLine, 0)
	assert.Contains(t, ansi.Strip(n.View()), "hunter")
	assert.Equal(t, 99, n.viewport.Width)
	assert.Equal(t, 15, n.viewport.Height)
}
