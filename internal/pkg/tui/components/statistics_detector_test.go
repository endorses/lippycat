//go:build tui || all

package components

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"math"
	"strings"
	"testing"
)

func TestStatisticsDetectorDiagnosticsOwnSnapshotAndKeepUnitsSeparate(t *testing.T) {
	reported := true
	d := &management.DetectorTelemetry{FlowEntries: 1, FlowEvictions: 2, FlowExpiredRemovals: 3, FlowPressureEpisodes: 4, FlowLastEvictionBatchSize: 5, FlowLastEvictionDurationNs: 6, CacheEntries: 7, CacheEvictions: 8, CacheExpiredRemovals: 9, CachePressureEpisodes: 10, CacheLastEvictionBatchSize: 11, CacheLastEvictionDurationNs: 12, SipIpPairEntries: 13, SipIpPairMaxEntries: 14, SipIpPairTtlEvictions: 15, SipIpPairCapEvictions: 16, SipIpPairPressureEpisodes: proto.Uint64(math.MaxUint64)}
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge", ProcessorAddr: "owner", SourceStatsReported: &reported, PacketsCaptured: 100, PacketsDropped: 3, Detector: d}}, nil)
	d.FlowEntries = 99 // Producer reuse before deferred statistics recomputation.
	stats := view.GetDistributedStats()
	require.EqualValues(t, 1, stats.HunterContributions[0].Detector.FlowEntries)
	require.InDelta(t, 3.0, stats.OverallDropRate, 1e-12)
	rendered := view.renderHunterDetectorDiagnostics()
	for _, want := range []string{"edge [owner]", "Flows: 1 entries; 2 cap removals; 3 expiry removals; 4 pressure episodes", "Last eviction: 5 entries; 6 ns", "Cache: 7 entries; 8 cap removals; 9 expiry removals; 10 pressure episodes", "Last eviction: 11 entries; 12 ns", "SIP pairs: 13 entries; 14 max entries; 16 cap removals; 15 TTL removals; 18446744073709551615 pressure episodes", "not packet loss or health"} {
		require.Contains(t, rendered, want)
	}
	require.NotContains(t, rendered, "%")
	require.Contains(t, view.renderDistributedSubView(), "Hunter detector diagnostics")
}
func TestStatisticsDetectorAvailabilityAndReportedZero(t *testing.T) {
	for _, state := range []string{"missing", "zero", "unreported", "legacy"} {
		t.Run(state, func(t *testing.T) {
			reported := state != "unreported"
			hunter := HunterInfo{ID: "edge", SourceStatsReported: &reported}
			if state != "missing" {
				hunter.Detector = &management.DetectorTelemetry{}
			}
			if state == "legacy" {
				hunter.SourceStatsReported = nil
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{hunter}, nil)
			view.GetDistributedStats()
			rendered := view.renderHunterDetectorDiagnostics()
			if state == "missing" || state == "unreported" {
				require.Contains(t, rendered, "unavailable")
				require.NotContains(t, rendered, "Flows: 0")
			} else {
				require.Contains(t, rendered, "Flows: 0 entries")
				require.Contains(t, rendered, "SIP pairs: 0 entries")
			}
			if state == "legacy" {
				require.Contains(t, rendered, "Source availability: unknown")
			}
		})
	}
}

func TestNodesViewOwnsDetectorSnapshotsAcrossAdapters(t *testing.T) {
	for _, path := range []string{"hunters", "hunters and processors", "processors", "incremental"} {
		t.Run(path, func(t *testing.T) {
			source := HunterInfo{ID: "edge", ProcessorAddr: "owner", Detector: &management.DetectorTelemetry{FlowEntries: 7}}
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
			source.Detector.FlowEntries = 99
			require.EqualValues(t, 7, view.GetHuntersForProcessor("owner")[0].Detector.FlowEntries)
		})
	}
}

func TestSIPPairPressureDistinguishesLegacyAbsenceAndReportedZero(t *testing.T) {
	for _, available := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy absent", true: "reported zero"}[available], func(t *testing.T) {
			reported := true
			detector := &management.DetectorTelemetry{FlowEntries: 7, SipIpPairEntries: 9}
			if available {
				detector.SipIpPairPressureEpisodes = proto.Uint64(0)
			}
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{{ID: "edge", SourceStatsReported: &reported, Detector: detector}}, nil)
			view.GetDistributedStats()
			rendered := view.renderHunterDetectorDiagnostics()
			require.Contains(t, rendered, "Flows: 7 entries")
			require.Contains(t, rendered, "SIP pairs: 9 entries")
			if available {
				require.Contains(t, rendered, "0 pressure episodes")
				require.NotContains(t, rendered, "pressure episodes: unavailable")
			} else {
				require.Contains(t, rendered, "pressure episodes: unavailable")
			}
		})
	}
}

func TestStatisticsLastEvictionRequiresAnActualBatch(t *testing.T) {
	for _, sample := range []struct {
		name                  string
		flowBatch, cacheBatch uint64
	}{
		{name: "initialized without eviction"},
		{name: "flow measured zero duration", flowBatch: 3},
		{name: "cache measured zero duration", cacheBatch: 5},
	} {
		t.Run(sample.name, func(t *testing.T) {
			reported := true
			view := NewStatisticsView()
			view.UpdateDistributedStats([]HunterInfo{{ID: "edge", SourceStatsReported: &reported, Detector: &management.DetectorTelemetry{FlowLastEvictionBatchSize: sample.flowBatch, CacheLastEvictionBatchSize: sample.cacheBatch}}}, nil)
			view.GetDistributedStats()
			rendered := view.renderHunterDetectorDiagnostics()
			require.Contains(t, rendered, "Flows: 0 entries")
			require.Contains(t, rendered, "Cache: 0 entries")
			flow, cache, _ := strings.Cut(rendered, "    Cache:")
			if sample.flowBatch == 0 {
				require.Contains(t, flow, "Last eviction: unavailable")
			} else {
				require.Contains(t, flow, "Last eviction: 3 entries; 0 ns")
			}
			if sample.cacheBatch == 0 {
				require.Contains(t, cache, "Last eviction: unavailable")
			} else {
				require.Contains(t, cache, "Last eviction: 5 entries; 0 ns")
			}
			require.NotContains(t, rendered, "Last eviction: 0 entries; 0 ns")
		})
	}
}
