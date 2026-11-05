package source

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchQueueRefusalCounterSaturatesWithoutCountingOtherDrops(t *testing.T) {
	s := NewAtomicStats()
	s.AddDropped(4)
	s.AddRetirementDiscards(2)
	require.True(t, s.Snapshot().BatchQueueRefusedPacketProductsKnown)
	require.Zero(t, s.Snapshot().BatchQueueRefusedPacketProducts)
	s.AddBatchQueueRefusedPacketProducts(math.MaxUint64 - 1)
	s.AddBatchQueueRefusedPacketProducts(3)
	require.Equal(t, uint64(math.MaxUint64), s.Snapshot().BatchQueueRefusedPacketProducts)
	s.AddBatchQueueRefusedPacketProducts(1)
	require.Equal(t, uint64(math.MaxUint64), s.Snapshot().BatchQueueRefusedPacketProducts)
}

func TestGRPCSourceCountsOnlyFullQueueRefusals(t *testing.T) {
	for _, internal := range []bool{false, true} {
		t.Run(map[bool]string{false: "wire", true: "internal"}[internal], func(t *testing.T) {
			s := NewGRPCSource(GRPCSourceConfig{BatchBuffer: 1})
			push := func() bool {
				if internal {
					return s.PushInternal(&PacketBatch{Envelopes: []*pipeline.PacketEnvelope{{Data: []byte{1}}, {Data: []byte{2}}}})
				}
				return s.Push(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}, {Data: []byte{2}}}})
			}
			require.True(t, push())
			require.Zero(t, s.Stats().BatchQueueRefusedPacketProducts)
			require.False(t, push())
			require.True(t, s.Stats().BatchQueueRefusedPacketProductsKnown)
			require.EqualValues(t, 2, s.Stats().BatchQueueRefusedPacketProducts)
			require.EqualValues(t, 2, s.Stats().PacketsDropped)
			<-s.batches
			require.True(t, push())
			require.EqualValues(t, 2, s.Stats().BatchQueueRefusedPacketProducts)
		})
	}
}

func TestBatchQueueRefusalAvailabilityRoundTrip(t *testing.T) {
	for _, value := range []*uint64{nil, proto.Uint64(0), proto.Uint64(8)} {
		in := &data.PacketBatch{Stats: &data.BatchStats{BatchQueueRefusedPacketProducts: value}}
		batch, err := FromProtoBatchE(in)
		require.NoError(t, err)
		require.Equal(t, value != nil, batch.Stats.BatchQueueRefusedPacketProducts != nil)
		out, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.True(t, proto.Equal(in, out))
	}
}
