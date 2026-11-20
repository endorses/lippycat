//go:build processor || tap || all

package source

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalBatchQueueAvailabilityUsesSampledOwner(t *testing.T) {
	s := NewLocalSource(DefaultLocalSourceConfig())
	publish := func(available bool) {
		t.Helper()
		before := s.Stats()
		s.batchMu.Lock()
		s.currentBatch = append(s.currentBatch, &pipeline.PacketEnvelope{})
		s.batchMu.Unlock()
		s.sendBatch()
		batch := <-s.batches
		require.NotNil(t, batch.Stats.QueueGaugesAvailable)
		require.NotNil(t, batch.Stats.BufferUsageAvailable)
		require.Equal(t, available, batch.Stats.GetQueueGaugesAvailable())
		require.Equal(t, available, batch.Stats.GetBufferUsageAvailable())
		require.Zero(t, batch.Stats.BufferUsage)
		require.Equal(t, before.CounterEpoch, batch.Stats.CounterEpoch)
		require.Equal(t, before.PacketsCaptured, batch.Stats.TotalCaptured)
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.True(t, proto.Equal(batch.Stats, wire.Stats))
	}
	publish(false)
	buffer := capture.NewPacketBuffer(t.Context(), 2)
	s.packetBuffer.Store(buffer)
	publish(true)
	buffer.Close()
	publish(true)
	s.packetBuffer.Store(nil)
	publish(false)
}

func TestLocalBatchConversionPreservesQueueAvailability(t *testing.T) {
	for _, queues := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		for _, usage := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			batch := &PacketBatch{Stats: &data.BatchStats{QueueGaugesAvailable: queues, BufferUsageAvailable: usage}}
			wire, err := batch.ToProtoBatchE()
			require.NoError(t, err)
			require.True(t, proto.Equal(batch.Stats, wire.Stats))
			if queues != nil {
				want := *queues
				*queues = !want
				require.Equal(t, want, *wire.Stats.QueueGaugesAvailable)
				*queues = want
			}
			if usage != nil {
				want := *usage
				*usage = !want
				require.Equal(t, want, *wire.Stats.BufferUsageAvailable)
				*usage = want
			}
		}
	}
}
