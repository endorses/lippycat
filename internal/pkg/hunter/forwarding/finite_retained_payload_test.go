//go:build hunter || all

package forwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

func TestTCPOriginalsLeaseEndsWhenFinitePublicationIsCanceled(t *testing.T) {
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	producer, err := NewChecked(Config{
		BatchSize: 1, BatchTimeout: time.Hour, FiniteReplayQueue: queue, PreserveTCPOriginals: true,
		ForwardingPayloadPool: payloadbudget.New(4096),
	}, stats.New(), nil, t.Context(), queue.batches)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, producer.Close()) })
	packet := replayQueuePacket(t, 1)
	packet.Source.CapturePolicyGeneration = producer.captureGeneration
	var released int
	packet.ReleaseRetainedPacket = func() { released++ }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, producer.PublishDetachedRetainedPacket(ctx, packet, nil), context.Canceled)
	require.Equal(t, 1, released)
	packet.ReleaseForwardingPayload()
	require.Equal(t, 1, released)
	require.Empty(t, queue.batches)
}

func TestDetachedFiniteRetainedPublicationFlushesAndWaitsWithoutPartialCharge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		metadata := &data.PacketMetadata{Protocol: "SMTP", Email: &data.EmailMetadata{Subject: "detached mail"}}
		metadataBytes, err := grpcadapter.MetadataReservationBytes(metadata)
		require.NoError(t, err)
		productBytes := uint64(len(first.Data)) + metadataBytes
		pool := payloadbudget.New(productBytes)
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		collector := stats.New()
		producer, err := NewChecked(Config{BatchSize: 10, BatchTimeout: time.Hour, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, collector, nil, t.Context(), queue.batches)
		require.NoError(t, err)
		defer func() { require.NoError(t, producer.Close()) }()
		first.Source.CapturePolicyGeneration = producer.captureGeneration
		second.Source.CapturePolicyGeneration = producer.captureGeneration
		sender, stream, stop := newFiniteReplaySender(t, queue, &flowStats{}, packetwire.OfflineProvenanceVersion)
		defer stop()
		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
		sender.ReleaseAdmission()
		started := time.Now()
		require.NoError(t, producer.PublishMatchedRetainedPacket(t.Context(), first, metadata))
		result := make(chan error, 1)
		go func() { result <- producer.PublishMatchedRetainedPacket(t.Context(), second, metadata) }()
		synctest.Wait()
		require.Empty(t, result)
		require.Len(t, queue.batches, 1)
		require.EqualValues(t, 1, collector.GetMatched(), "waiting for payload capacity does not admit a match")
		require.Empty(t, stream.batches)
		require.Equal(t, productBytes, pool.Snapshot().Bytes)
		require.Nil(t, second.Metadata)
		require.Zero(t, second.PreparedMetadataReservationBytes())
		require.NoError(t, producer.WithCaptureBoundary(func() error { return nil }))
		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
		require.NoError(t, <-result)
		producer.SendBatch()
		require.NoError(t, sender.WaitDelivery(t.Context()))
		for i, expected := range []*pipeline.PacketEnvelope{first, second} {
			batch := <-stream.batches
			requireReplayQueueBatch(t, batch, uint64(i+1), expected)
			require.EqualValues(t, i+1, batch.GetStats().GetFilteredMatched())
			require.EqualValues(t, i+1, batch.GetStats().GetSelectedPacketProducts())
			require.Equal(t, "detached mail", batch.GetPackets()[0].GetMetadata().GetEmail().GetSubject())
		}
		require.Zero(t, time.Since(started))
		require.Zero(t, collector.GetDropped())
		require.NotNil(t, collector.ToProto(0).ForwardingPayloadRefusedPacketProducts)
		require.Zero(t, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
		require.Zero(t, pool.Snapshot().Bytes)
		rejected := replayQueuePacket(t, 3)
		rejected.Source.CapturePolicyGeneration = producer.captureGeneration
		rejected.CurrentCaptureSelection = func() bool { return false }
		require.ErrorIs(t, producer.PublishMatchedRetainedPacket(t.Context(), rejected, metadata), ErrCaptureProvenance)
		require.EqualValues(t, 2, collector.ToProto(0).PacketsMatched)
		require.EqualValues(t, 1, collector.ToProto(0).GetPrequeueBoundaryRefusedPacketProducts())
	})
}

func TestDetachedFiniteRetainedCancellationPreservesAcceptedPrefix(t *testing.T) {
	for _, sealing := range []bool{false, true} {
		t.Run(map[bool]string{false: "route_capacity", true: "another_seal"}[sealing], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first, second, third := replayQueuePacket(t, 1), replayQueuePacket(t, 2), replayQueuePacket(t, 3)
				pool := payloadbudget.New(uint64(len(first.Data) + len(second.Data)))
				queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
				stats := &flowStats{}
				producer, err := NewChecked(Config{BatchSize: 10, BatchTimeout: time.Hour, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, stats, nil, t.Context(), queue.batches)
				require.NoError(t, err)
				defer func() { require.NoError(t, producer.Close()) }()
				sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
				defer stop()
				sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
				sender.ReleaseAdmission()
				for _, packet := range []*pipeline.PacketEnvelope{first, second, third} {
					packet.Source.CapturePolicyGeneration = producer.captureGeneration
				}
				require.NoError(t, producer.PublishDetachedRetainedPacket(t.Context(), first, nil))
				producer.SendBatch()
				require.NoError(t, producer.PublishDetachedRetainedPacket(t.Context(), second, nil))
				sealed := make(chan struct{})
				if sealing {
					go func() { producer.SendBatch(); close(sealed) }()
					synctest.Wait()
					require.Empty(t, sealed)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				released := &atomic.Int64{}
				third.ReleaseCaptureSelection = func() { released.Add(1) }
				result := make(chan error, 1)
				go func() { result <- producer.PublishDetachedRetainedPacket(ctx, third, nil) }()
				synctest.Wait()
				require.Empty(t, result)
				cancel()
				require.ErrorIs(t, <-result, context.Canceled)
				require.EqualValues(t, 1, released.Load())
				require.Len(t, queue.batches, 1)
				require.EqualValues(t, len(first.Data)+len(second.Data), pool.Snapshot().Bytes)
				sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
				if sealing {
					<-sealed
				} else {
					producer.SendBatch()
				}
				err = sender.WaitDelivery(t.Context())
				require.ErrorIs(t, err, ErrDeliveryIncomplete)
				require.ErrorIs(t, err, context.Canceled)
				requireReplayQueueBatch(t, <-stream.batches, 1, first)
				requireReplayQueueBatch(t, <-stream.batches, 2, second)
				require.Zero(t, pool.Snapshot().Bytes)
			})
		})
	}
}

func TestDetachedFiniteRetainedWaitRechecksAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		candidate := replayQueuePacket(t, 1)
		pool := payloadbudget.New(uint64(len(candidate.Data)))
		occupied, err := pool.TryCredit(uint64(len(candidate.Data)))
		require.NoError(t, err)
		defer occupied.Close()
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		producer, err := NewChecked(Config{BatchSize: 1, BatchTimeout: time.Hour, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), queue.batches)
		require.NoError(t, err)
		defer func() { require.NoError(t, producer.Close()) }()
		candidate.Source.CapturePolicyGeneration = producer.captureGeneration
		allowed := &atomic.Bool{}
		allowed.Store(true)
		candidate.CurrentCaptureSelection = allowed.Load
		result := make(chan error, 1)
		go func() { result <- producer.PublishDetachedRetainedPacket(t.Context(), candidate, nil) }()
		synctest.Wait()
		require.Empty(t, result)
		allowed.Store(false)
		occupied.Close()
		require.ErrorIs(t, <-result, ErrCaptureProvenance)
		require.Empty(t, queue.batches)
		require.False(t, queue.Incomplete())
		require.Zero(t, pool.Snapshot().Bytes)
	})
}

func TestFiniteDrainRefusesAnImpossibleInputAndOutputReservation(t *testing.T) {
	input, product := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
	limit := uint64(len(product.Data))
	pool := payloadbudget.New(limit)
	buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
		RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool,
		FiniteForwardingBackpressure: true,
	})
	require.NoError(t, err)
	defer buffer.Close()
	require.NoError(t, buffer.SendBlockingContext(t.Context(), captureadapter.ToPacketInfo(input)))
	held := <-buffer.Receive()
	defer held.ReleaseForwardingPayload()
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	collector := stats.New()
	producer, err := NewChecked(Config{BatchSize: 1, BatchTimeout: time.Hour, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, collector, testPacketBufferProvider{buffer}, t.Context(), queue.batches)
	require.NoError(t, err)
	defer func() { require.NoError(t, producer.Close()) }()
	product.Source.CapturePolicyGeneration = producer.captureGeneration
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = producer.PublishDetachedRetainedPacket(context.WithValue(ctx, finiteRawHolderKey{}, buffer), product, nil)
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.EqualValues(t, 1, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, collector.ToProto(0).GetForwardingMetadataRefusedPacketProducts(), "one combined staging reservation has a single disposition")
	require.EqualValues(t, 1, collector.GetDropped())
	require.True(t, queue.Incomplete())
	require.Empty(t, queue.batches)
	held.ReleaseProcessedForwardingBytes()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteDrainRefusesPinnedRawProofAndMetadataCoexistence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		input, product := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		metadata := &data.PacketMetadata{Protocol: "SIP"}
		metadataBytes, err := grpcadapter.MetadataReservationBytes(metadata)
		require.NoError(t, err)
		proof := []byte{1, 2, 3}
		product.BorrowCaptureSelectionProof(proof)
		// The derived packet would fit alone. Its detached proof makes the
		// same reservation impossible while the distinct raw owner is pinned.
		limit := uint64(len(input.Data)+len(product.Data)) + metadataBytes
		pool := payloadbudget.New(limit)
		buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
			RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true,
		})
		require.NoError(t, err)
		defer buffer.Close()
		require.NoError(t, buffer.SendBlockingContext(t.Context(), captureadapter.ToPacketInfo(input)))
		held := <-buffer.Receive()
		defer held.ReleaseForwardingPayload()
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		collector := stats.New()
		producer, err := NewChecked(Config{BatchSize: 1, FiniteReplayQueue: queue,
			ForwardingPayloadPool: pool, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
		}, collector, testPacketBufferProvider{buffer}, t.Context(), queue.batches)
		require.NoError(t, err)
		defer func() { require.NoError(t, producer.Close()) }()
		product.Source.CapturePolicyGeneration = producer.captureGeneration
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		err = producer.PublishDetachedRetainedPacket(context.WithValue(ctx, finiteRawHolderKey{}, buffer), product, metadata)
		require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
		require.Zero(t, time.Since(start), "a pinned owner cannot release itself to satisfy an impossible reservation")
		require.EqualValues(t, 1, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
		require.EqualValues(t, len(input.Data), pool.Snapshot().Bytes)
		held.ReleaseProcessedForwardingBytes()
		require.Zero(t, pool.Snapshot().Bytes)
	})
}

func TestDetachedFiniteCanceledProductCountsOnlyActualOwnerRetirement(t *testing.T) {
	for _, owner := range []string{"operation", "manager", "shutdown"} {
		t.Run(owner, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				candidate := replayQueuePacket(t, 1)
				pool := payloadbudget.New(uint64(len(candidate.Data)))
				occupied, err := pool.TryCredit(uint64(len(candidate.Data)))
				require.NoError(t, err)
				defer occupied.Close()
				q := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
				c := stats.New()
				lifetime, stop := context.WithCancel(t.Context())
				defer stop()
				var shutdown atomic.Bool
				m, err := NewChecked(Config{BatchSize: 1, FiniteReplayQueue: q, ForwardingPayloadPool: pool, ShutdownCutoff: shutdown.Load}, c, nil, lifetime, q.batches)
				require.NoError(t, err)
				defer func() { require.NoError(t, m.Close()) }()
				candidate.Source.CapturePolicyGeneration = m.captureGeneration
				candidate.ReleaseCaptureSelection = stop // cleanup can retire the manager after an unrelated refusal
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() { result <- m.PublishDetachedRetainedPacket(ctx, candidate, nil) }()
				synctest.Wait()
				require.Empty(t, result)
				switch owner {
				case "operation":
					cancel()
				case "manager":
					stop()
				case "shutdown":
					shutdown.Store(true)
					stop()
				}
				require.ErrorIs(t, <-result, context.Canceled)
				s := c.ToProto(0)
				require.NotNil(t, s.ForwardingPayloadRefusedPacketProducts)
				require.Zero(t, s.GetForwardingPayloadRefusedPacketProducts())
				require.EqualValues(t, 1, s.BatchChannelDrops)
				require.Zero(t, s.GetRetirementDiscards())
				require.Equal(t, owner == "shutdown", s.GetShutdownDiscardedPacketProducts() == 1)
				require.Equal(t, owner == "manager", s.GetManagerRetirementDiscardedPacketProducts() == 1)
			})
		})
	}
}
