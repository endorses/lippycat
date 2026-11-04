package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRemoteRetirementStatsPreserveOptionalAvailability(t *testing.T) {
	client := &Client{addr: "processor.test:55555"}
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		report := &management.ConnectedHunter{Stats: &management.HunterStats{RetirementDiscards: count, PacketsDropped: 10, BatchChannelDrops: 3}}
		wire, err := proto.Marshal(report)
		require.NoError(t, err)
		var decoded management.ConnectedHunter
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		got := client.convertToHunterInfo(&decoded)
		require.Equal(t, count != nil, got.RetirementDiscardsKnown)
		require.Equal(t, report.Stats.GetRetirementDiscards(), got.RetirementDiscards)
		require.EqualValues(t, 10, got.PacketsDropped)
		require.EqualValues(t, 3, got.BatchChannelDrops)
	}
	got := client.convertToHunterInfo(&management.ConnectedHunter{})
	require.True(t, got.StatsUnavailable)
	require.False(t, got.RetirementDiscardsKnown)
}
