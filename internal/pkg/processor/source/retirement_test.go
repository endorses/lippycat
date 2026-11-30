package source

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalSourceBatchPublishesSeparateRetirementStage(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{BatchSize: 1, BatchBuffer: 1})
	defer s.radiusProcessor.Close()
	s.ctx = t.Context()
	s.stats.AddDropped(3)
	s.stats.addShutdownDiscards(2)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("packet")}, nil, nil, nil)
	batch := <-s.Batches()
	require.NotNil(t, batch.Stats.BatchQueueRefusedPacketProducts)
	require.Zero(t, batch.Stats.GetBatchQueueRefusedPacketProducts(), "generic rejection and retirement are not queue refusal")
	require.NotNil(t, batch.Stats.RetirementDiscards)
	require.EqualValues(t, 2, batch.Stats.GetRetirementDiscards())
	require.EqualValues(t, 3, batch.Stats.BatchChannelDrops)
	require.EqualValues(t, 5, batch.Stats.Dropped)
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.EqualValues(t, 2, wire.Stats.GetRetirementDiscards())
	require.Equal(t, proto.Uint64(2), wire.Stats.ShutdownDiscardedPacketProducts)
	require.Nil(t, wire.Stats.ManagerRetirementDiscardedPacketProducts)
	require.EqualValues(t, 5, wire.Stats.Dropped)
}

func TestLocalBatchConversionPreservesLegacyRetirementAvailability(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(9)} {
		batch := &PacketBatch{Stats: &data.BatchStats{RetirementDiscards: count}}
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.Equal(t, count != nil, wire.Stats.RetirementDiscards != nil)
		require.Equal(t, batch.Stats.GetRetirementDiscards(), wire.Stats.GetRetirementDiscards())
	}
}

func TestBatchConversionPreservesIndependentDiscardCauses(t *testing.T) {
	for _, stats := range []*data.BatchStats{
		{}, {RetirementDiscards: proto.Uint64(2)},
		{ShutdownDiscardedPacketProducts: proto.Uint64(0)},
		{ManagerRetirementDiscardedPacketProducts: proto.Uint64(4)},
		{ShutdownDiscardedPacketProducts: proto.Uint64(5), ManagerRetirementDiscardedPacketProducts: proto.Uint64(0)},
	} {
		wire, err := (&PacketBatch{Stats: stats}).ToProtoBatchE()
		require.NoError(t, err)
		require.True(t, proto.Equal(stats, wire.Stats))
	}
}
