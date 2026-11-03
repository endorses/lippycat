package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestHunterConversionDetachesOptionalDetectorDiagnostics(t *testing.T) {
	client := &Client{addr: "owner"}
	for _, stats := range []*management.HunterStats{nil, {}, {Detector: &management.DetectorTelemetry{}}, {Detector: &management.DetectorTelemetry{FlowEntries: 1, CacheEntries: 2, FlowEvictions: 3, CacheEvictions: 4, FlowExpiredRemovals: 5, CacheExpiredRemovals: 6, FlowPressureEpisodes: 7, CachePressureEpisodes: 8, FlowLastEvictionDurationNs: 9, CacheLastEvictionDurationNs: 10, FlowLastEvictionBatchSize: 11, CacheLastEvictionBatchSize: 12, SipIpPairEntries: 13, SipIpPairMaxEntries: 14, SipIpPairTtlEvictions: 15, SipIpPairCapEvictions: 16, SipIpPairPressureEpisodes: proto.Uint64(17)}}} {
		wire := &management.ConnectedHunter{Stats: stats}
		got := client.convertToHunterInfo(wire)
		require.True(t, proto.Equal(wire.GetStats().GetDetector(), got.Detector))
		if stats != nil && stats.Detector != nil {
			require.NotSame(t, stats.Detector, got.Detector)
			old := got.Detector.FlowEntries
			stats.Detector.FlowEntries++
			require.Equal(t, old, got.Detector.FlowEntries)
		} else {
			require.Nil(t, got.Detector)
		}
	}
}
