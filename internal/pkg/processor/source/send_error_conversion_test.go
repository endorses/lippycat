//go:build processor || tap || all

package source

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestSendErrorPacketProductsSourceBatchConversion(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		input := &data.PacketBatch{HunterId: "remote", Stats: &data.BatchStats{SendErrorPacketProducts: count, CounterEpoch: "sender", CountersSaturated: proto.Bool(true), Dropped: 10}}
		batch, err := FromProtoBatchE(input)
		require.NoError(t, err)
		output, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.True(t, proto.Equal(input, output))
		if count != nil {
			*input.Stats.SendErrorPacketProducts = 5
			require.NotEqual(t, *input.Stats.SendErrorPacketProducts, *output.Stats.SendErrorPacketProducts)
		}
		require.Equal(t, "sender", output.Stats.CounterEpoch)
		require.True(t, output.Stats.GetCountersSaturated())
	}
}
