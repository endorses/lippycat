// Package detectortelemetry projects detector diagnostics without creating or
// mutating detection state. Nil identifies unavailable data rather than zeros.
package detectortelemetry

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"google.golang.org/protobuf/proto"
)

// Snapshot returns a detached diagnostic snapshot. Entries are gauges, removals
// and pressure episodes are cumulative, and last eviction sizes/durations are
// samples. These values are not packet-loss counts.
func Snapshot(d interface{ Telemetry() detector.Telemetry }) *management.DetectorTelemetry {
	if d == nil {
		return nil
	}
	switch owner := d.(type) {
	case *detector.Detector:
		if owner == nil {
			return nil
		}
	case *detector.ScopedSet:
		if owner == nil {
			return nil
		}
	}
	s := d.Telemetry()
	return &management.DetectorTelemetry{
		FlowEntries: s.FlowEntries, CacheEntries: s.CacheEntries,
		FlowEvictions: s.FlowEvictions, CacheEvictions: s.CacheEvictions,
		FlowExpiredRemovals: s.FlowExpiredRemovals, CacheExpiredRemovals: s.CacheExpiredRemovals,
		FlowPressureEpisodes: s.FlowPressureEpisodes, CachePressureEpisodes: s.CachePressureEpisodes,
		FlowLastEvictionDurationNs: s.FlowLastEvictionDurationNs, CacheLastEvictionDurationNs: s.CacheLastEvictionDurationNs,
		FlowLastEvictionBatchSize: s.FlowLastEvictionBatchSize, CacheLastEvictionBatchSize: s.CacheLastEvictionBatchSize,
		SipIpPairEntries: s.SIPIPPairEntries, SipIpPairMaxEntries: s.SIPIPPairMaxEntries,
		SipIpPairTtlEvictions: s.SIPIPPairTTLEvictions, SipIpPairCapEvictions: s.SIPIPPairCapEvictions,
		SipIpPairPressureEpisodes: proto.Uint64(s.SIPIPPairPressureEpisodes),
	}
}
