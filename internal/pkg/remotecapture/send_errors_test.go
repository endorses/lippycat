package remotecapture

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSendErrorRemoteOptionalSourceSnapshot(t *testing.T) {
	c := &Client{addr: "receiver"}
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		r := &management.ConnectedHunter{SourceStatsReported: proto.Bool(true), Stats: &management.HunterStats{SendErrorPacketProducts: count, PacketsDropped: 7, TransportLosses: 3, CounterEpoch: "source", CountersSaturated: proto.Bool(false)}}
		wire, err := proto.Marshal(r)
		require.NoError(t, err)
		var decoded management.ConnectedHunter
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		got := c.convertToHunterInfo(&decoded)
		require.Equal(t, count != nil, got.SendErrorPacketProductsKnown)
		require.Equal(t, r.Stats.GetSendErrorPacketProducts(), got.SendErrorPacketProducts)
		require.EqualValues(t, 7, got.PacketsDropped)
		require.EqualValues(t, 3, got.TransportLosses)
		require.Equal(t, "source", got.CounterEpoch)
		*decoded.Stats.CountersSaturated = true
		require.False(t, *got.CountersSaturated)
	}
	got := c.convertToHunterInfo(&management.ConnectedHunter{})
	require.True(t, got.StatsUnavailable)
	require.False(t, got.SendErrorPacketProductsKnown)
	// Native tap/legacy sources with ordinary statistics still lack this stage.
	got = c.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "native"}})
	require.False(t, got.SendErrorPacketProductsKnown)
}
