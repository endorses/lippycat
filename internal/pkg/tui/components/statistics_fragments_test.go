//go:build tui || all

package components

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestFragmentStatisticsKeepCurrentCaptureAndLossUnitsSeparate(t *testing.T) {
	reported := true
	value := fragmenttelemetry.ToProto("capture-first", fragmenttelemetry.ModeLive, capture.OfflineFragmentDiagnostics{
		IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 9, CompletedDatagrams: 2, RejectedFragments: math.MaxUint64, InFlightDatagrams: 1, InFlightFragments: 2, InFlightPayloadBytes: 24, Rejections: capture.FragmentRejectionCounts{Malformed: math.MaxUint64, Saturated: true}},
		IPv6: capture.IPv6DefragSnapshot{ObservedFragments: 7, CompletedDatagrams: 1, AtomicDatagrams: 3, RejectedFragments: 2, ExpiredDatagrams: 4, Rejections: capture.FragmentRejectionCounts{OverlapConflict: 1, Invalidated: 1}},
	})
	view := NewStatisticsView()
	hunter := HunterInfo{ID: "edge", ProcessorAddr: "owner", SourceStatsReported: &reported, PacketsCaptured: 100, PacketsDropped: 3, CounterEpoch: "collector", Fragments: value}
	view.UpdateDistributedStats([]HunterInfo{hunter}, nil)
	value.Ipv4.RejectionReasons.Malformed = 99
	stats := view.GetDistributedStats()
	require.EqualValues(t, uint64(math.MaxUint64), stats.HunterContributions[0].Fragments.Ipv4.RejectionReasons.Malformed)
	require.InDelta(t, 3.0, stats.OverallDropRate, 1e-12)
	rendered := view.renderHunterFragmentDiagnostics()
	for _, want := range []string{"edge [owner]", "capture-first", "live", "IPv4: 9 observed attempts; 2 completed datagrams; at least 18446744073709551615 rejected attempts", "1 datagrams; 2 fragments; 24 payload bytes", "lower bounds; malformed=18446744073709551615", "IPv6: 7 observed attempts; 1 completed datagrams; 3 atomic datagrams; 2 rejected attempts; 4 expired datagrams", "overlap_conflict=1", "invalidated=1", "not raw packet drops"} {
		require.Contains(t, rendered, want)
	}
	require.Contains(t, view.renderDistributedSubView(), "Hunter fragment reconstruction")
	hunter.Fragments = fragmenttelemetry.ToProto("capture-second", fragmenttelemetry.ModeOfflineFinal, capture.OfflineFragmentDiagnostics{})
	view.UpdateDistributedStats([]HunterInfo{hunter}, nil)
	view.GetDistributedStats()
	rendered = view.renderHunterFragmentDiagnostics()
	require.Contains(t, rendered, "offline_final; capture epoch capture-second")
	require.Contains(t, rendered, "IPv4: 0 observed attempts")
	require.NotContains(t, rendered, "capture-first")
	require.NotContains(t, rendered, "9 observed attempts")
	require.Equal(t, "collector", view.GetDistributedStats().HunterContributions[0].CounterEpoch)
}

func TestFragmentStatisticsUnavailableAndMeasuredZero(t *testing.T) {
	for _, state := range []string{"missing", "empty", "future", "unknown-mode", "unreported", "zero"} {
		t.Run(state, func(t *testing.T) {
			reported := state != "unreported"
			value := fragmenttelemetry.ToProto("capture", fragmenttelemetry.ModeLive, capture.OfflineFragmentDiagnostics{})
			switch state {
			case "missing":
				value = nil
			case "empty":
				value = &management.FragmentTelemetry{}
			case "future":
				value.Version++
			case "unknown-mode":
				value.Mode = "future"
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{{ID: "edge", SourceStatsReported: &reported, Fragments: value}}, nil)
			view.GetDistributedStats()
			rendered := view.renderHunterFragmentDiagnostics()
			if state == "zero" {
				require.Contains(t, rendered, "IPv4: 0 observed attempts")
				require.Contains(t, rendered, "IPv6: 0 observed attempts")
			} else {
				require.Contains(t, rendered, "Fragments: unavailable")
				require.NotContains(t, rendered, "0 observed attempts")
			}
		})
	}
}

func TestNodesViewOwnsFragmentSnapshotsAcrossAdapters(t *testing.T) {
	for _, path := range []string{"hunters", "hunters and processors", "processors", "incremental"} {
		t.Run(path, func(t *testing.T) {
			source := HunterInfo{ID: "edge", ProcessorAddr: "owner", Fragments: fragmenttelemetry.ToProto("capture", fragmenttelemetry.ModeLive, capture.OfflineFragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{Rejections: capture.FragmentRejectionCounts{Malformed: 7}}})}
			want := proto.Clone(source.Fragments)
			view := NewNodesView()
			switch path {
			case "hunters":
				view.SetHunters([]HunterInfo{source})
			case "hunters and processors":
				view.SetHuntersAndProcessors([]HunterInfo{source}, []string{"owner"})
			case "processors":
				view.SetProcessors([]ProcessorInfo{{Address: "owner", Hunters: []HunterInfo{source}}})
			case "incremental":
				view.AddHunter("owner", source)
			}
			source.Fragments.Ipv4.RejectionReasons.Malformed = 99
			require.True(t, proto.Equal(want, view.GetHuntersForProcessor("owner")[0].Fragments))
		})
	}
}
