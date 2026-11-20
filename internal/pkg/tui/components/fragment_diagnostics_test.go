//go:build tui || all

package components

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func fragmentStatisticsFixture() StatisticsView {
	view := NewStatisticsView()
	view.SetSize(180, 80)
	view.SetBridgeStats(&BridgeStatistics{PacketsReceived: 100, Running: 1, SamplingRatio: 1000})
	return view
}

func TestFragmentStatisticsRenderBothFamiliesWithExplicitUnitsAndReasons(t *testing.T) {
	view := fragmentStatisticsFixture()
	counts := capture.FragmentRejectionCounts{
		Malformed: 1, OverlapConflict: 2, HeaderConflict: 3, TerminalConflict: 4,
		Invalidated: 5, DatagramLimit: 6, FragmentLimit: 7, PayloadLimit: 8, DatagramFragmentLimit: 9,
	}
	ip4 := capture.IPv4DefragSnapshot{ObservedFragments: 100, CompletedDatagrams: 2, RejectedFragments: 40,
		ExpiredDatagrams: 3, InFlightDatagrams: 4, InFlightFragments: 5, InFlightPayloadBytes: 600, Rejections: counts}
	ip4.Rejections.Invalidated = 0 // IPv4 has no retained invalidation barrier.
	ip6 := capture.IPv6DefragSnapshot{ObservedFragments: 200, CompletedDatagrams: 7, AtomicDatagrams: 8,
		RejectedFragments: 45, ExpiredDatagrams: 9, RetainedDatagrams: 10, PoisonedDatagrams: 2,
		InFlightFragments: 11, InFlightPayloadBytes: 1200, Rejections: counts}
	view.GetDropStats().SetIPv4Defrag(ip4)
	view.GetDropStats().SetIPv6Defrag(ip6)
	rendered := ansi.Strip(view.buildHealthContent(180))
	for _, text := range []string{
		"IPv4: 100 fragment attempts; 40 rejected attempts",
		"IPv4 datagrams: 2 complete, 3 expired, 0 evicted",
		"IPv4 retained: 4 datagrams, 5 fragments, 600 bytes",
		"IPv6: 200 fragment attempts; 45 rejected attempts",
		"IPv6 datagrams: 7 complete, 8 atomic, 9 expired",
		"IPv6 retained: 10 slots (2 invalidated), 11 fragments, 1200 bytes",
	} {
		require.Contains(t, rendered, text)
	}
	for i, name := range []string{"malformed", "overlap_conflict", "header_conflict", "terminal_conflict", "invalidated", "datagram_limit", "fragment_limit", "payload_limit", "datagram_fragment_limit"} {
		require.Contains(t, rendered, fmt.Sprintf("IPv6 rejection %s: %d attempts", name, i+1))
	}
	require.NotContains(t, rendered, "IPv4 rejection invalidated")
	require.NotContains(t, rendered, "lower bounds")
	require.Zero(t, view.GetDropSummary().TotalDrops)
	require.False(t, view.GetDropStats().HasDrops())
	for _, line := range strings.Split(ansi.Strip(view.buildHealthContent(80)), "\n") {
		require.LessOrEqual(t, ansi.StringWidth(line), 80, "diagnostics wrap within the existing health columns")
	}
}

func TestFragmentStatisticsMarkSaturatedRejectionsAsLowerBounds(t *testing.T) {
	view := fragmentStatisticsFixture()
	view.GetDropStats().SetIPv4Defrag(capture.IPv4DefragSnapshot{ObservedFragments: 1, RejectedFragments: math.MaxUint64,
		InFlightDatagrams: 2, InFlightFragments: 3, InFlightPayloadBytes: 24,
		Rejections: capture.FragmentRejectionCounts{Malformed: math.MaxUint64, Saturated: true}})
	view.GetDropStats().SetIPv6Defrag(capture.IPv6DefragSnapshot{ObservedFragments: 1, RejectedFragments: math.MaxUint64,
		Rejections: capture.FragmentRejectionCounts{PayloadLimit: math.MaxUint64, Saturated: true}})
	rendered := ansi.Strip(view.buildHealthContent(180))
	for _, family := range []string{"IPv4", "IPv6"} {
		require.Contains(t, rendered, family+": 1 fragment attempts; at least 18446744073709551615 rejected attempts")
		require.Contains(t, rendered, family+" rejections: saturated; counts are lower bounds")
	}
	require.Contains(t, rendered, "IPv4 rejection malformed: at least 18446744073709551615 attempts")
	require.Contains(t, rendered, "IPv6 rejection payload_limit: at least 18446744073709551615 attempts")
	require.Contains(t, rendered, "IPv4 retained: 2 datagrams, 3 fragments, 24 bytes")
	require.NotContains(t, rendered, "rejection overlap_conflict")
	require.Zero(t, view.GetDropSummary().TotalDrops)
}

func TestFragmentStatsSnapshotsOwnValuesAndDoNotResetWithPacketDrops(t *testing.T) {
	drops := NewDropStats()
	ip4 := capture.IPv4DefragSnapshot{RejectedFragments: 1, Rejections: capture.FragmentRejectionCounts{Malformed: 1}}
	ip6 := capture.IPv6DefragSnapshot{RejectedFragments: 2, Rejections: capture.FragmentRejectionCounts{Invalidated: 2}}
	drops.SetIPv4Defrag(ip4)
	drops.SetIPv6Defrag(ip6)
	ip4.Rejections.Malformed = 100
	ip6.Rejections.Invalidated = 100
	snapshot := drops.GetSummary()
	require.EqualValues(t, 1, snapshot.IPv4Defrag.Rejections.Malformed)
	require.EqualValues(t, 2, snapshot.IPv6Defrag.Rejections.Invalidated)
	snapshot.IPv6Defrag.Rejections.Invalidated = 200
	require.EqualValues(t, 2, drops.GetSummary().IPv6Defrag.Rejections.Invalidated)
	drops.SetBufferDrops(10)
	drops.Reset()
	require.Zero(t, drops.GetSummary().TotalDrops)
	require.EqualValues(t, 1, drops.GetSummary().IPv4Defrag.RejectedFragments)
	require.EqualValues(t, 2, drops.GetSummary().IPv6Defrag.RejectedFragments)
}

func TestFragmentStatisticsDoNotInventUnavailableFamilyDiagnostics(t *testing.T) {
	view := fragmentStatisticsFixture()
	rendered := ansi.Strip(view.buildHealthContent(180))
	require.NotContains(t, rendered, "IPv4")
	require.NotContains(t, rendered, "IPv6")
}
