//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func forwardingBudgetMetadata(t *testing.T) *pipeline.Metadata {
	t.Helper()
	metadata, err := grpcadapter.MetadataFromProto(&data.PacketMetadata{Info: "metadata"})
	require.NoError(t, err)
	return metadata
}

func TestForwardingPayloadQueueSurvivesRouteRetirementAndEndsAtSend(t *testing.T) {
	pool := payloadbudget.New(100)
	queue := make(chan *pipeline.PacketBatch, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stats := &flowStats{}
	cfg := Config{BatchSize: 2, DeferAdmission: true, ForwardingPayloadPool: pool}
	first := New(cfg, stats, nil, ctx, queue)
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 60), Metadata: forwardingBudgetMetadata(t)}
	require.False(t, first.AddPacketToBatch(packet))
	require.EqualValues(t, 60+len(packet.Metadata.Payload), pool.Snapshot().Bytes)
	rejected := &pipeline.PacketEnvelope{Data: make([]byte, 41)}
	_, err := first.AddObservedPacket(rejected)
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	require.EqualValues(t, 1, stats.dropped.Load())
	first.SendBatch()
	require.Len(t, queue, 1)
	require.NoError(t, first.Close())
	require.EqualValues(t, 60+len(packet.Metadata.Payload), pool.Snapshot().Bytes)
	second := New(cfg, stats, nil, ctx, queue)
	defer func() { require.NoError(t, second.Close()) }()
	stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
	second.stream = stream
	require.True(t, second.sendBatch(<-queue))
	require.EqualValues(t, 1, stats.forwarded.Load())
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestForwardingPayloadTerminalPathsSettleOnce(t *testing.T) {
	for _, outcome := range []string{"selection", "close", "queue_refused", "sink_error", "no_stream", "encode_error"} {
		t.Run(outcome, func(t *testing.T) {
			pool := payloadbudget.New(20)
			cfg := Config{BatchSize: 8, ForwardingPayloadPool: pool}
			if outcome == "sink_error" {
				cfg.BatchSink = func(*pipeline.PacketBatch) error { return errors.New("spool unavailable") }
			}
			m := New(cfg, &flowStats{}, nil, t.Context(), nil)
			defer func() { require.NoError(t, m.Close()) }()
			current := true
			packet := &pipeline.PacketEnvelope{Data: make([]byte, 10), Metadata: forwardingBudgetMetadata(t), CurrentCaptureSelection: func() bool { return current }}
			require.False(t, m.AddPacketToBatch(packet))
			require.EqualValues(t, 10+len(packet.Metadata.Payload), pool.Snapshot().Bytes)
			switch outcome {
			case "selection":
				current = false
				m.SendBatch()
			case "close":
				require.NoError(t, m.Close())
			case "queue_refused", "sink_error":
				m.SendBatch()
			case "no_stream":
				require.True(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}}))
				m.currentBatch = nil
			case "encode_error":
				m.stream = &recordingStream{ctx: t.Context(), sent: make(chan struct{}, 1)}
				packet.Metadata.Encoding = 255
				require.False(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}}))
				m.currentBatch = nil
			}
			packet.ReleaseForwardingPayload()
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}
func TestForwardingPayloadHeldUntilBlockedSendReturns(t *testing.T) {
	pool := payloadbudget.New(30)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := New(Config{BatchSize: 8, ForwardingPayloadPool: pool, SendTimeout: time.Hour}, &flowStats{}, nil, ctx, nil)
	defer func() { require.NoError(t, m.Close()) }()
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 20), Metadata: forwardingBudgetMetadata(t)}
	require.False(t, m.AddPacketToBatch(packet))
	m.currentBatch = nil
	stream := &blockingStream{ctx: ctx, started: make(chan struct{})}
	m.stream = stream
	done := make(chan bool, 1)
	go func() { done <- m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}}) }()
	<-stream.started
	require.EqualValues(t, 20+len(packet.Metadata.Payload), pool.Snapshot().Bytes)
	_, err := pool.TryAcquire(nil, []byte{1})
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	cancel()
	require.False(t, <-done)
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestForwardingPayloadCountsRADIUSFullPacketClone(t *testing.T) {
	pool := payloadbudget.New(30)
	m := New(Config{BatchSize: 8, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 10), RADIUS: &radius.Observation{Packet: make([]byte, 10)}, Metadata: forwardingBudgetMetadata(t)}
	require.False(t, m.AddPacketToBatch(packet))
	require.EqualValues(t, 20+len(packet.Metadata.Payload), pool.Snapshot().Bytes)
	require.NoError(t, m.Close())
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestDiskReplayPayloadDeferralPreservesCustodyAndRefinesCredit(t *testing.T) {
	pool := payloadbudget.New(4096)
	stats := &flowStats{}
	m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, stats, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 40), Metadata: forwardingBudgetMetadata(t)}
	require.True(t, m.AddPacketToBatch(packet))
	m.SendBatch()
	require.Zero(t, pool.Snapshot().Bytes)
	before := m.diskBuffer.GetMetrics()
	holder, err := pool.TryAcquire(nil, make([]byte, 4096))
	require.NoError(t, err)
	batch, settled, err := m.readBudgetedDiskBatch()
	require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
	require.Nil(t, batch)
	require.Zero(t, settled.PacketProducts)
	require.Equal(t, before, m.diskBuffer.GetMetrics(), "deferred read must preserve exact disk custody")
	holder.Release()
	batch, settled, err = m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.NotNil(t, batch)
	require.Zero(t, settled.PacketProducts)
	require.EqualValues(t, 40+len(packet.Metadata.Payload), pool.Snapshot().Bytes, "surplus conservative prefix credit must be returned")
	require.True(t, m.sendBatch(batch))
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestDiskReplayImpossibleCreditSettlesAdmittedRecordOnce(t *testing.T) {
	pool := payloadbudget.New(40)
	m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	require.NoError(t, m.diskBuffer.Write(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: make([]byte, 40)}}}))
	batch, settled, err := m.readBudgetedDiskBatch()
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.Nil(t, batch)
	require.EqualValues(t, 1, settled.PacketProducts)
	batch, settled, err = m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.Nil(t, batch)
	require.Zero(t, settled.PacketProducts)
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestForwardingPayloadRefusalCountsOnlyCapacityAtSelectedStaging(t *testing.T) {
	collector := stats.New()
	require.Nil(t, collector.ToProto(0).ForwardingPayloadRefusedPacketProducts)
	var sealed *pipeline.PacketBatch
	cfg := Config{BatchSize: 1, ForwardingPayloadPool: payloadbudget.New(8), BatchSink: func(b *pipeline.PacketBatch) error { sealed = b; return nil }}
	cfg.ExternalProducer = true
	sender := New(cfg, collector, nil, t.Context(), nil)
	require.Nil(t, collector.ToProto(0).ForwardingPayloadRefusedPacketProducts)
	require.NoError(t, sender.Close())
	cfg.ExternalProducer = false
	producer := New(cfg, collector, nil, t.Context(), nil)
	defer func() { require.NoError(t, producer.Close()) }()
	initial := collector.ToProto(0)
	require.NotNil(t, initial.ForwardingPayloadRefusedPacketProducts)
	require.Zero(t, initial.GetForwardingPayloadRefusedPacketProducts())
	holder, err := cfg.ForwardingPayloadPool.TryCredit(8)
	require.NoError(t, err)
	defer holder.Close()
	require.False(t, producer.AddPacketToBatch(&pipeline.PacketEnvelope{Data: []byte("full")}))
	_, err = producer.AddObservedPacket(&pipeline.PacketEnvelope{Data: make([]byte, 9)})
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.EqualValues(t, 2, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
	require.EqualValues(t, 2, collector.GetDropped())
	_, err = producer.AddObservedPacket(&pipeline.PacketEnvelope{Data: make([]byte, 9), CurrentCaptureSelection: func() bool { return false }})
	require.ErrorIs(t, err, ErrCaptureProvenance)
	holder.Close()
	require.True(t, producer.AddPacketToBatch(&pipeline.PacketEnvelope{Data: []byte("ok")}))
	producer.SendBatch()
	require.True(t, sealed.Stats.ForwardingPayloadRefusedPacketProductsKnown)
	require.EqualValues(t, 2, sealed.Stats.ForwardingPayloadRefusedPacketProducts)
	require.EqualValues(t, 3, sealed.Stats.BatchChannelDrops)
	require.Equal(t, initial.CounterEpoch, sealed.Stats.CounterEpoch)
	cfg.ForwardingPayloadPool.CloseAdmission()
	_, err = producer.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("closed")})
	require.ErrorIs(t, err, payloadbudget.ErrClosed)
	after := collector.ToProto(0)
	require.EqualValues(t, 4, after.BatchChannelDrops)
	require.EqualValues(t, 2, after.GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, after.GetBatchQueueRefusedPacketProducts())
	require.Zero(t, initial.GetForwardingPayloadRefusedPacketProducts())
}
