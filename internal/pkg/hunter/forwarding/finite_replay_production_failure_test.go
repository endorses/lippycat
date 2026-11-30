//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestFiniteReplayProductionFaultSurvivesSenderReplacement(t *testing.T) {
	for _, observe := range []bool{false, true} {
		t.Run(map[bool]string{false: "immediate", true: "observed"}[observe], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			first, rejected := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
			pool := payloadbudget.New(uint64(len(first.Data)))
			queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
			stats := &flowStats{}
			producer, err := NewChecked(Config{BatchSize: 1, HunterID: "edge", FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, stats, nil, ctx, queue.batches)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, producer.Close()) })
			require.True(t, producer.AddPacketToBatch(first))
			producer.SendBatch()
			old, oldStream, stopOld := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
			old.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
			old.ReleaseAdmission()
			if observe {
				full, err := producer.AddObservedPacket(rejected)
				require.False(t, full)
				require.ErrorIs(t, err, payloadbudget.ErrFull)
			} else {
				require.False(t, producer.AddPacketToBatch(rejected))
			}
			stopOld()
			require.Empty(t, oldStream.batches)
			// A later rejection cannot erase the first, temporary budget error.
			_, err = producer.AddObservedPacket(&pipeline.PacketEnvelope{Data: make([]byte, len(first.Data)+1)})
			require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
			sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
			defer stop()
			sender.ReleaseAdmission()
			err = sender.WaitDelivery(ctx)
			require.ErrorIs(t, err, ErrDeliveryIncomplete)
			require.ErrorIs(t, err, payloadbudget.ErrFull)
			require.NotErrorIs(t, err, payloadbudget.ErrTooLarge)
			require.Len(t, stream.batches, 1, "settlement must transmit the accepted prefix")
			requireReplayQueueBatch(t, <-stream.batches, 1, first)
			require.EqualValues(t, 2, stats.GetDropped())
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}

func TestFiniteReplayReportsRawPacketMetadataAdmissionFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 2)
	defer buffer.Close()
	pool := payloadbudget.New(1)
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	stats := &flowStats{}
	producer, err := NewChecked(Config{BatchSize: 1, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, stats, testPacketBufferProvider{buffer}, ctx, queue.batches)
	require.NoError(t, err)
	defer func() { require.NoError(t, producer.Close()) }()
	var wg sync.WaitGroup
	wg.Add(1)
	go producer.ForwardPackets(&wg)
	require.NoError(t, buffer.SendBlockingContext(ctx, sipPacketInfo(t)))
	buffer.CloseInputs()
	wg.Wait()
	sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
	defer stop()
	sender.ReleaseAdmission()
	err = sender.WaitDelivery(ctx)
	require.ErrorIs(t, err, ErrDeliveryIncomplete)
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.ErrorContains(t, err, "normalize observed packet metadata")
	require.Empty(t, stream.batches)
	require.EqualValues(t, 1, stats.GetDropped())
	require.Zero(t, pool.Snapshot().Bytes)
}
