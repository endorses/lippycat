//go:build processor || tap || all

package source

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchConversionPreservesCounterEpochAndSaturationAvailability(t *testing.T) {
	for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		batch := &PacketBatch{Stats: &data.BatchStats{CounterEpoch: "opaque-source-lifetime", CountersSaturated: saturated}}
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.Equal(t, batch.Stats.CounterEpoch, wire.Stats.CounterEpoch)
		require.Equal(t, saturated, wire.Stats.CountersSaturated)
		if saturated != nil {
			want := *saturated
			*saturated = !want
			require.Equal(t, want, *wire.Stats.CountersSaturated)
		}
	}
	legacy, err := (&PacketBatch{Stats: &data.BatchStats{}}).ToProtoBatchE()
	require.NoError(t, err)
	require.Empty(t, legacy.Stats.CounterEpoch)
	require.Nil(t, legacy.Stats.CountersSaturated)
}
