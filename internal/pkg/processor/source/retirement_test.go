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
	s.stats.AddRetirementDiscards(2)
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
