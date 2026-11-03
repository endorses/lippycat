package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSIPIPPairTelemetrySurvivesWireAndHunterJSON(t *testing.T) {
	hunter := &management.ConnectedHunter{
		HunterId: "edge",
		Stats: &management.HunterStats{Detector: &management.DetectorTelemetry{
			SipIpPairEntries:      7,
			SipIpPairMaxEntries:   100,
			SipIpPairTtlEvictions: 2,
			SipIpPairCapEvictions: 3,
		}},
	}
	wire, err := proto.Marshal(hunter)
	require.NoError(t, err)
	var received management.ConnectedHunter
	require.NoError(t, proto.Unmarshal(wire, &received))

	for _, pretty := range []bool{false, true} {
		body, err := HunterToJSON(&received, pretty)
		require.NoError(t, err)
		var got struct {
			Stats struct {
				Detector map[string]uint64 `json:"detector"`
			} `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(body, &got))
		require.Equal(t, map[string]uint64{
			"sip_ip_pair_entries":       7,
			"sip_ip_pair_max_entries":   100,
			"sip_ip_pair_ttl_evictions": 2,
			"sip_ip_pair_cap_evictions": 3,
		}, got.Stats.Detector)
	}
}

func TestSIPIPPairPressurePresenceSurvivesWireAndHunterListJSON(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pressure *uint64
	}{{"legacy absent", nil}, {"explicit zero", proto.Uint64(0)}, {"pressure", proto.Uint64(5)}} {
		t.Run(tc.name, func(t *testing.T) {
			original := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{Detector: &management.DetectorTelemetry{SipIpPairPressureEpisodes: tc.pressure}}}
			encoded, err := proto.Marshal(original)
			require.NoError(t, err)
			var received management.ConnectedHunter
			require.NoError(t, proto.Unmarshal(encoded, &received))
			require.Equal(t, tc.pressure, received.Stats.Detector.SipIpPairPressureEpisodes)
			for _, pretty := range []bool{false, true} {
				single, err := HunterToJSON(&received, pretty)
				require.NoError(t, err)
				listed, err := HuntersToJSON([]*management.ConnectedHunter{&received}, pretty)
				require.NoError(t, err)
				var hunter map[string]any
				var hunters []map[string]any
				require.NoError(t, json.Unmarshal(single, &hunter))
				require.NoError(t, json.Unmarshal(listed, &hunters))
				require.Len(t, hunters, 1)
				for _, view := range []map[string]any{hunter, hunters[0]} {
					telemetry := view["stats"].(map[string]any)["detector"].(map[string]any)
					value, present := telemetry["sip_ip_pair_pressure_episodes"]
					if tc.pressure == nil {
						require.False(t, present, "legacy absence must not become a measured zero")
					} else {
						require.True(t, present)
						require.Equal(t, float64(*tc.pressure), value, "explicit counters must remain numeric, including zero")
					}
				}
			}
		})
	}
}
