package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestHunterResourceAvailabilityJSON(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats *management.HunterStats
	}{
		{"missing", nil},
		{"legacy", &management.HunterStats{MemoryRssBytes: 40, MemoryLimitBytes: 100}},
		{"measured zero with finite limit", &management.HunterStats{MemoryRssAvailable: true, MemoryLimitState: management.MemoryLimitState_MEMORY_LIMIT_FINITE}},
		{"unavailable RSS with finite limit", &management.HunterStats{MemoryLimitBytes: 100, MemoryLimitState: management.MemoryLimitState_MEMORY_LIMIT_FINITE}},
		{"unlimited with RSS", &management.HunterStats{MemoryRssBytes: 40, MemoryRssAvailable: true, MemoryLimitState: management.MemoryLimitState_MEMORY_LIMIT_UNLIMITED}},
		{"future limit state", &management.HunterStats{MemoryRssAvailable: true, MemoryLimitState: management.MemoryLimitState(99)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: tc.stats}
			var single struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			encoded, err := HunterToJSON(hunter, false)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(encoded, &single))

			var topology struct {
				Hunters []struct {
					Stats map[string]json.RawMessage `json:"stats"`
				} `json:"hunters"`
			}
			encoded, err = TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{Hunters: []*management.ConnectedHunter{hunter}}}, false)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(encoded, &topology))
			require.Len(t, topology.Hunters, 1)
			require.Equal(t, single.Stats, topology.Hunters[0].Stats)
			if tc.stats == nil {
				require.Nil(t, single.Stats)
				return
			}
			var rssAvailable bool
			var limitState management.MemoryLimitState
			require.NoError(t, json.Unmarshal(single.Stats["memory_rss_available"], &rssAvailable))
			require.NoError(t, json.Unmarshal(single.Stats["memory_limit_state"], &limitState))
			require.Equal(t, tc.stats.MemoryRssAvailable, rssAvailable)
			require.Equal(t, tc.stats.MemoryLimitState, limitState)
			var rss uint64
			require.NoError(t, json.Unmarshal(single.Stats["memory_rss_bytes"], &rss))
			require.Equal(t, tc.stats.MemoryRssBytes, rss)
			if tc.stats.MemoryLimitBytes != 0 {
				var limit uint64
				require.NoError(t, json.Unmarshal(single.Stats["memory_limit_bytes"], &limit))
				require.Equal(t, tc.stats.MemoryLimitBytes, limit)
			}
		})
	}
}
