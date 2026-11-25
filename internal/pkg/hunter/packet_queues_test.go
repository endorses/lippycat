//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestPacketQueueTelemetryRunOwnersSurviveRouteAndNilCapture(t *testing.T) {
	h, err := New(Config{HunterID: "queue-owner", ProcessorAddr: "127.0.0.1:1", ForwardingPayloadBytes: 64, BatchQueueSize: 2, BatchSize: 2})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	initial := h.GetStatsCollector().ToProto(0).PacketQueues
	require.Nil(t, initial.Capture)
	require.Nil(t, initial.InputPayload)
	require.NotEmpty(t, initial.ForwardingPayload.OwnerEpoch)
	require.NotEmpty(t, initial.BatchQueue.OwnerEpoch)
	require.Zero(t, initial.BatchQueue.Len)
	config := forwarding.Config{HunterID: "queue-owner", BatchSize: 2, ExternalProducer: true, DeferAdmission: true, ForwardingPayloadPool: h.forwardingPayloadPool}
	ctx, cancel := context.WithCancel(t.Context())
	first := forwarding.New(config, h.statsCollector, h.captureManager, ctx, h.batchQueue)
	t.Cleanup(func() { cancel(); first.Wait(); require.NoError(t, first.Close()) })
	raw := []byte("12345678")
	for range 2 {
		full, err := first.AddObservedPacket(&pipeline.PacketEnvelope{Data: raw, LinkType: 1, CaptureTime: time.Unix(123, 0), CaptureLength: len(raw), OriginalLength: len(raw)})
		require.NoError(t, err)
		if full {
			first.SendBatch()
		}
	}
	queued := h.GetStatsCollector().ToProto(0).PacketQueues
	require.EqualValues(t, 1, queued.BatchQueue.Len)
	require.EqualValues(t, 8, queued.ForwardingPayload.BackingBytes, "two products share one backing allocation")
	cancel()
	first.Wait()
	require.NoError(t, first.Close())
	secondCtx, secondCancel := context.WithCancel(t.Context())
	second := forwarding.New(config, h.statsCollector, h.captureManager, secondCtx, h.batchQueue)
	secondCancel()
	second.Wait()
	require.NoError(t, second.Close())
	after := h.GetStatsCollector().ToProto(0).PacketQueues
	require.Equal(t, queued.ForwardingPayload, after.ForwardingPayload, "transport generations do not own the shared pool")
	require.Equal(t, queued.BatchQueue, after.BatchQueue, "transport generations do not own the run channel")
	require.Empty(t, after.Holdings, "joined route owners retire their stage contributions")
	batch := <-h.batchQueue
	sealed := packetqueuetelemetry.ToProto(batch.Stats.PacketQueues)
	require.Equal(t, initial.BatchQueue.OwnerEpoch, sealed.BatchQueue.OwnerEpoch)
	require.Equal(t, queued.ForwardingPayload, sealed.ForwardingPayload)
	require.Zero(t, sealed.BatchQueue.Len, "sealed report precedes its own channel admission")
	for _, packet := range batch.Packets {
		packet.ReleaseForwardingPayload()
	}
	final := h.GetStatsCollector().ToProto(0).PacketQueues
	require.Zero(t, final.ForwardingPayload.ReservedBytes)
	require.Equal(t, initial.ForwardingPayload.OwnerEpoch, final.ForwardingPayload.OwnerEpoch)
	require.Equal(t, initial.BatchQueue.OwnerEpoch, final.BatchQueue.OwnerEpoch)
}
