package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSelectionRevalidationPresenceAndNonadditiveRoundTrip(t *testing.T) {
	for _, rejected := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		batch := &data.PacketBatch{Stats: &data.BatchStats{
			CounterEpoch: "source", CountersSaturated: proto.Bool(false),
			Dropped: 20, BatchChannelDrops: 10,
			SelectionRevalidationRejectedPacketProducts: rejected,
		}}
		domain, err := FromPacketBatch(batch)
		require.NoError(t, err)
		require.Equal(t, rejected != nil, domain.Stats.SelectionRevalidationRejectedPacketProductsKnown)
		require.Equal(t, batch.Stats.GetSelectionRevalidationRejectedPacketProducts(), domain.Stats.SelectionRevalidationRejectedPacketProducts)
		wire, err := ToPacketBatch(domain)
		require.NoError(t, err)
		require.True(t, proto.Equal(batch, wire))
		encoded, err := proto.Marshal(wire)
		require.NoError(t, err)
		decoded := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		require.True(t, proto.Equal(batch, decoded))
		if rejected != nil {
			*wire.Stats.SelectionRevalidationRejectedPacketProducts = 8
			require.Equal(t, *rejected, domain.Stats.SelectionRevalidationRejectedPacketProducts)
			require.Equal(t, *rejected, decoded.Stats.GetSelectionRevalidationRejectedPacketProducts())
		}
		require.EqualValues(t, 20, wire.Stats.Dropped)
		require.EqualValues(t, 10, wire.Stats.BatchChannelDrops)
		require.Equal(t, "source", wire.Stats.CounterEpoch)
		require.False(t, wire.Stats.GetCountersSaturated())

		heartbeat := &management.HunterStats{PacketsDropped: 20, BatchChannelDrops: 10, CounterEpoch: "source", SelectionRevalidationRejectedPacketProducts: rejected}
		encoded, err = proto.Marshal(heartbeat)
		require.NoError(t, err)
		restored := &management.HunterStats{}
		require.NoError(t, proto.Unmarshal(encoded, restored))
		require.True(t, proto.Equal(heartbeat, restored))
	}
}
