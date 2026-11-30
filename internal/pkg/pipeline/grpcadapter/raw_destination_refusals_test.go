package grpcadapter

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawDestinationRefusalRoundTripPresence(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(13), proto.Uint64(math.MaxUint64)} {
		for _, saturated := range []bool{false, true} {
			input := &data.PacketBatch{Stats: &data.BatchStats{
				RawDestinationRefusedPacketProducts: count,
				CounterEpoch:                        "source",
				CountersSaturated:                   proto.Bool(saturated),
				Dropped:                             7,
				BatchChannelDrops:                   5,
			}}
			batch, err := FromPacketBatch(input)
			require.NoError(t, err)
			require.Equal(t, count != nil, batch.Stats.RawDestinationRefusedPacketProductsKnown)
			require.Equal(t, input.Stats.GetRawDestinationRefusedPacketProducts(), batch.Stats.RawDestinationRefusedPacketProducts)
			wire, err := ToPacketBatch(batch)
			require.NoError(t, err)
			require.True(t, proto.Equal(input, wire))
			if count != nil {
				*wire.Stats.RawDestinationRefusedPacketProducts = 2
				require.Equal(t, *count, batch.Stats.RawDestinationRefusedPacketProducts)
			}
		}
	}
}
