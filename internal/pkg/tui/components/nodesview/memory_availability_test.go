//go:build tui || all

package nodesview

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestMeasuredZeroMemoryDiffersFromUnavailable(t *testing.T) {
	for _, available := range []bool{false, true} {
		h := types.HunterInfo{MemoryRSSAvailable: available, CPUPercent: -1}
		_, memory, _, _, _, _ := hunterMetricValues(h, NodeChanges{}, 4)
		if available {
			require.Equal(t, "0", memory)
		} else {
			require.Equal(t, "-", memory)
		}
	}
}

func TestMemoryLimitStateControlsResourceObservations(t *testing.T) {
	h := types.HunterInfo{MemoryRSSAvailable: true, MemoryRSSBytes: 950, MemoryLimitBytes: 1000, MemoryLimitState: management.MemoryLimitState_MEMORY_LIMIT_FINITE}
	var r resourceObservation
	for h.MetricsSampleTimeNS = 1; h.MetricsSampleTimeNS <= 3; h.MetricsSampleTimeNS++ {
		r.observe(h, DefaultResourceThresholds())
	}
	require.Equal(t, ResourceHigh, r.memory.level)
	h.MemoryLimitState = management.MemoryLimitState_MEMORY_LIMIT_UNLIMITED
	r.observe(h, DefaultResourceThresholds())
	require.Equal(t, ResourceNormal, r.memory.level, "unlimited cannot provide a utilization denominator")
	h.MemoryLimitState = management.MemoryLimitState_MEMORY_LIMIT_FINITE
	h.MemoryRSSBytes = 0
	h.MetricsSampleTimeNS++
	r.observe(h, DefaultResourceThresholds())
	require.Equal(t, ResourceNormal, r.memory.level, "known zero clears pressure")
	h.MemoryLimitBytes = 0
	h.MetricsSampleTimeNS++
	r.observe(h, DefaultResourceThresholds())
	require.Equal(t, ResourceNormal, r.memory.level, "finite zero cannot form a percentage")
	h.MemoryRSSBytes, h.MemoryLimitBytes = 950, 1000
	h.MemoryLimitState = management.MemoryLimitState(99)
	for range 3 {
		h.MetricsSampleTimeNS++
		r.observe(h, DefaultResourceThresholds())
	}
	require.Equal(t, ResourceNormal, r.memory.level, "unknown future state must not invent a finite limit")
}

func TestExplicitMemoryUnavailabilityDoesNotReuseLegacyValues(t *testing.T) {
	for _, tc := range []struct {
		name      string
		available bool
		state     management.MemoryLimitState
		memory    string
	}{
		{"RSS unavailable with new limit state", false, management.MemoryLimitState_MEMORY_LIMIT_FINITE, "-"},
		{"limit unavailable with measured RSS", true, management.MemoryLimitState_MEMORY_LIMIT_UNAVAILABLE, "950"},
		{"unlimited with unavailable RSS", false, management.MemoryLimitState_MEMORY_LIMIT_UNLIMITED, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := types.HunterInfo{MemoryRSSBytes: 950, MemoryLimitBytes: 1000, MemoryRSSAvailable: tc.available, MemoryLimitState: tc.state}
			var r resourceObservation
			for h.MetricsSampleTimeNS = 1; h.MetricsSampleTimeNS <= 3; h.MetricsSampleTimeNS++ {
				r.observe(h, DefaultResourceThresholds())
			}
			require.Equal(t, ResourceNormal, r.memory.level)
			_, memory, _, _, _, _ := hunterMetricValues(h, NodeChanges{}, 4)
			require.Equal(t, tc.memory, memory)
		})
	}
}
