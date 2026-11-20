//go:build tui || all

package components

import (
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func TestOfflineFragmentDiagnosticsRenderWithoutInventingLiveBridge(t *testing.T) {
	view := NewStatisticsView()
	view.SetSize(180, 80)
	view.SetOfflineStatistics(offline.Statistics{Packets: 3}, offline.Statistics{Packets: 1})
	view.GetDropStats().SetIPv4Defrag(capture.IPv4DefragSnapshot{ObservedFragments: 3, CompletedDatagrams: 1, ExpiredDatagrams: 1})
	view.GetDropStats().SetIPv6Defrag(capture.IPv6DefragSnapshot{ObservedFragments: 2, RejectedFragments: 1, Rejections: capture.FragmentRejectionCounts{Malformed: 1}})
	require.Nil(t, view.bridgeStats)
	rendered := ansi.Strip(view.renderOfflineStatistics())
	require.Contains(t, rendered, "Physical input fragment diagnostics (final global scan)")
	require.Contains(t, rendered, "IPv4: 3 fragment attempts; 0 rejected attempts")
	require.Contains(t, rendered, "IPv4 retained: 0 datagrams, 0 fragments, 0 bytes")
	require.Contains(t, rendered, "IPv6 rejection malformed: 1 attempts")
	require.Zero(t, view.GetDropSummary().TotalDrops)
	// Query filtering never recomputes physical fragment observations.
	view.SetOfflineStatistics(offline.Statistics{Packets: 3}, offline.Statistics{})
	require.Contains(t, ansi.Strip(view.renderOfflineStatistics()), "IPv4: 3 fragment attempts; 0 rejected attempts")
}
