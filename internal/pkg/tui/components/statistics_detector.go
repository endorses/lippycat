//go:build tui || all

package components

import (
	"fmt"
	"strings"
)

func (s *StatisticsView) renderHunterDetectorDiagnostics() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return ""
	}
	var result strings.Builder
	result.WriteString("Hunter detector diagnostics\n")
	result.WriteString("Entries are gauges; removals and pressure episodes are lifetime counts.\n")
	result.WriteString("Last batch/duration describe one episode. These are not packet loss or health.\n")
	for _, hunter := range s.distributedStats.HunterContributions {
		identity := sanitizeEventText(hunter.ID)
		if hunter.ProcessorAddr != "" {
			identity += " [" + sanitizeEventText(hunter.ProcessorAddr) + "]"
		}
		fmt.Fprintf(&result, "\n  %s\n", identity)
		d := hunter.Detector
		if hunter.StatsUnavailable || hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported || d == nil {
			result.WriteString("    Detector diagnostics: unavailable\n")
			continue
		}
		if hunter.SourceStatsReported == nil {
			result.WriteString("    Source availability: unknown (received snapshot)\n")
		}
		fmt.Fprintf(&result, "    Flows: %d entries; %d cap removals; %d expiry removals; %d pressure episodes\n", d.FlowEntries, d.FlowEvictions, d.FlowExpiredRemovals, d.FlowPressureEpisodes)
		result.WriteString(renderDetectorLastEviction(d.FlowLastEvictionBatchSize, d.FlowLastEvictionDurationNs))
		fmt.Fprintf(&result, "    Cache: %d entries; %d cap removals; %d expiry removals; %d pressure episodes\n", d.CacheEntries, d.CacheEvictions, d.CacheExpiredRemovals, d.CachePressureEpisodes)
		result.WriteString(renderDetectorLastEviction(d.CacheLastEvictionBatchSize, d.CacheLastEvictionDurationNs))
		pressure := "pressure episodes: unavailable"
		if d.SipIpPairPressureEpisodes != nil {
			pressure = fmt.Sprintf("%d pressure episodes", d.GetSipIpPairPressureEpisodes())
		}
		fmt.Fprintf(&result, "    SIP pairs: %d entries; %d max entries; %d cap removals; %d TTL removals; %s\n", d.SipIpPairEntries, d.SipIpPairMaxEntries, d.SipIpPairCapEvictions, d.SipIpPairTtlEvictions, pressure)
	}
	return result.String()
}

func renderDetectorLastEviction(batchSize, durationNS uint64) string {
	if batchSize == 0 {
		return "      Last eviction: unavailable\n"
	}
	return fmt.Sprintf("      Last eviction: %d entries; %d ns\n", batchSize, durationNS)
}
