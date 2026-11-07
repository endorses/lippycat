package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCounterMetadataConversionAndConsumerClonePreserveAvailability(t *testing.T) {
	c := &Client{}
	for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		report := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "collector", CountersSaturated: saturated}}
		got := c.convertToHunterInfo(report)
		require.Equal(t, "collector", got.CounterEpoch)
		require.Equal(t, saturated, got.CountersSaturated)
		cloned := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{got})
		if saturated != nil {
			want := *saturated
			*saturated = !want
			*got.CountersSaturated = !want
			require.Equal(t, want, *cloned[0].CountersSaturated)
		}
	}
	for _, stats := range []*management.HunterStats{nil, {}} {
		got := c.convertToHunterInfo(&management.ConnectedHunter{Stats: stats})
		require.Empty(t, got.CounterEpoch)
		require.Nil(t, got.CountersSaturated)
	}
}
