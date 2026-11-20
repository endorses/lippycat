//go:build tui || all

package nodesview

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/stretchr/testify/require"
)

func TestFragmentDiagnosticsReachAllNodeViewsWithoutCounterAddition(t *testing.T) {
	processors, _ := trackerFixture()
	hunter := &processors[0].Hunters[0]
	hunter.Fragments = fragmenttelemetry.ToProto("physical-capture", fragmenttelemetry.ModeLive, capture.OfflineFragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 11}, IPv6: capture.IPv6DefragSnapshot{ObservedFragments: 13}})
	params := TableViewParams{Processors: processors, Hunters: processors[0].Hunters, Width: 180, HunterLines: make(map[int]int), ProcessorLines: make(map[int]int)}
	tree, _ := RenderTreeView(params)
	flat, _ := RenderFlatView(params)
	graph := RenderGraphView(GraphViewParams{Processors: processors, Hunters: processors[0].Hunters, Width: 180, Height: 60}).Content
	for _, output := range []string{tree, flat, graph} {
		require.Contains(t, output, "capture epoch physical-capture")
		require.Contains(t, output, "IPv4: 11 observed attempts")
		require.Contains(t, output, "IPv6: 13 observed attempts")
		require.Equal(t, 1, strings.Count(output, "capture epoch physical-capture"))
		require.NotContains(t, output, "24 observed attempts")
	}
}

func TestFragmentEpochDisplayIsBoundedAndControlSafe(t *testing.T) {
	value := fragmenttelemetry.ToProto("capture\n\x1b[31m"+strings.Repeat("x", 300), fragmenttelemetry.ModeLive, capture.OfflineFragmentDiagnostics{})
	lines := FragmentDiagnosticLines(value, true)
	require.Len(t, lines, 7)
	require.NotContains(t, lines[0], "\n")
	require.NotContains(t, lines[0], "\x1b")
	require.Less(t, len(lines[0]), 140)
	require.Equal(t, []string{"Fragments: unavailable"}, FragmentDiagnosticLines(value, false))
}
