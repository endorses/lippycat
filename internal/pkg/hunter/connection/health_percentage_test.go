//go:build hunter || all

package connection

import (
	"context"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestHealthPercentagePreservesFlooredThresholdWithoutOverflow(t *testing.T) {
	for _, test := range []struct {
		name      string
		n, d      uint64
		threshold uint8
		want      bool
	}{
		{"unavailable", math.MaxUint64, 0, 10, false},
		{"zero", 0, 1, 10, false},
		{"drop fraction below eleven", 1099, 10000, 10, false},
		{"drop eleven", 1100, 10000, 10, true},
		{"occupancy fraction below eightyone", 8099, 10000, 80, false},
		{"occupancy eightyone", 8100, 10000, 80, true},
		{"largest equal counters", math.MaxUint64, math.MaxUint64, 10, true},
		{"largest occupancy", math.MaxUint64, math.MaxUint64, 80, true},
		{"numerator product overflow", math.MaxUint64/100 + 1, 1, 10, true},
		{"denominator product overflow", 1, math.MaxUint64, 80, false},
		{"large below threshold", math.MaxUint64 / 10, math.MaxUint64, 10, false},
	} {
		t.Run(test.name, func(t *testing.T) { require.Equal(t, test.want, floorPercentExceeds(test.n, test.d, test.threshold)) })
	}
}

func TestHealthReportedDropHeuristicCannotWrapHealthy(t *testing.T) {
	for _, test := range []struct {
		captured, dropped uint64
		want              management.HunterStatus
	}{
		{math.MaxUint64, math.MaxUint64, management.HunterStatus_STATUS_WARNING},
		{1, math.MaxUint64/100 + 1, management.HunterStatus_STATUS_WARNING},
		{10000, 1099, management.HunterStatus_STATUS_HEALTHY},
		{10000, 1100, management.HunterStatus_STATUS_WARNING},
		{0, math.MaxUint64, management.HunterStatus_STATUS_HEALTHY},
	} {
		manager := &Manager{ctx: context.Background(), statsCollector: &mockStatsCollector{captured: test.captured, dropped: test.dropped}}
		manager.setSelection("connected", "", "")
		require.Equal(t, test.want, manager.calculateStatus())
	}
}
