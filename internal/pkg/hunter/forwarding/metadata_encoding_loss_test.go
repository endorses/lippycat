//go:build hunter || all

package forwarding

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

func TestForwardingMetadataEncodingLossUsesItsOwnStage(t *testing.T) {
	pool := payloadbudget.New(1 << 16)
	buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 2})
	require.NoError(t, err)
	t.Cleanup(buffer.Close)
	collector := stats.New()
	require.Nil(t, collector.ToProto(0).ForwardingMetadataEncodingErrorPacketProducts)
	published := make(chan *pipeline.PacketBatch, 1)
	manager, err := NewChecked(Config{
		BatchSize: 1, ForwardingPayloadPool: pool,
		BatchSink: func(b *pipeline.PacketBatch) error { published <- b; return nil },
	}, collector, testPacketBufferProvider{buffer}, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	before := collector.ToProto(0)
	require.NotNil(t, before.ForwardingMetadataEncodingErrorPacketProducts)
	require.Zero(t, before.GetForwardingMetadataEncodingErrorPacketProducts())

	envelope := replayQueuePacket(t, 1)
	metadata := &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: string([]byte{0xff})}}
	_, err = manager.AddObservedPacketWithPreparation(envelope, func() error {
		return grpcadapter.SetMetadataWithPool(envelope, metadata, pool)
	})
	require.ErrorIs(t, err, grpcadapter.ErrMetadataEncoding)
	require.EqualValues(t, 1, collector.ToProto(0).GetForwardingMetadataEncodingErrorPacketProducts())
	require.Zero(t, collector.GetDropped(), "the native publisher owns any compatibility drop")
	require.Zero(t, pool.Snapshot().Bytes)

	// Combined finite reservation returns a wrapped staging error.
	manager.recordFiniteAdmissionFailure(stagingPayloadError{err})
	manager.recordMetadataPreparationFailure(grpcadapter.ErrMetadataCapacity, true)
	require.True(t, manager.AddPacketToBatch(replayQueuePacket(t, 2)))
	require.NoError(t, manager.sealBatch(t.Context()))
	batch := <-published
	require.True(t, batch.Stats.ForwardingMetadataEncodingErrorPacketProductsKnown)
	require.EqualValues(t, 2, batch.Stats.ForwardingMetadataEncodingErrorPacketProducts)
	require.EqualValues(t, 1, batch.Stats.ForwardingMetadataRefusedPacketProducts)
	require.Zero(t, batch.Stats.ForwardingPayloadRefusedPacketProducts)
	require.EqualValues(t, 2, batch.Stats.BatchChannelDrops)
	require.Zero(t, before.GetForwardingMetadataEncodingErrorPacketProducts())
	wire, err := grpcadapter.ToPacketBatch(batch)
	require.NoError(t, err)
	require.EqualValues(t, 2, wire.Stats.GetForwardingMetadataEncodingErrorPacketProducts())
}
