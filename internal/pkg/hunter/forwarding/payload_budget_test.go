//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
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
	observation := &radius.Observation{Packet: make([]byte, 10)}
	charge, ok := observation.RetainedCloneSize()
	require.True(t, ok)
	pool := payloadbudget.New(20 + charge)
	m := New(Config{BatchSize: 8, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	packet := &pipeline.PacketEnvelope{Data: make([]byte, 10), RADIUS: observation, Metadata: forwardingBudgetMetadata(t)}
	require.False(t, m.AddPacketToBatch(packet))
	require.EqualValues(t, charge+10+uint64(len(packet.Metadata.Payload)), pool.Snapshot().Bytes)
	require.NoError(t, m.Close())
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestDiskReplayPayloadDeferralPreservesCustodyAndRefinesCredit(t *testing.T) {
	pool := payloadbudget.New(4096)
	stats := &flowStats{}
	m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, stats, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	metadata := &data.PacketMetadata{Protocol: "DNS", Info: "query", Details: map[string]string{"query": "example.test"}}
	packet := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3, 4}}
	require.NoError(t, grpcadapter.SetMetadataWithPool(packet, metadata, pool))
	require.True(t, m.AddPacketToBatch(packet))
	charge := pool.ReservationSnapshot()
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
	restored := pool.ReservationSnapshot()
	require.Positive(t, charge.MetadataBytes)
	require.Equal(t, charge, restored, "the native metadata charge and its backing survive disk custody")
	require.Equal(t, packet.Metadata.Details, batch.Packets[0].Metadata.Details)
	require.Equal(t, packet.Metadata.Info, batch.Packets[0].Metadata.Info)
	other := &pipeline.PacketEnvelope{Data: make([]byte, 4096-restored.ReservedBytes+1)}
	_, err = m.AddObservedPacket(other)
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	require.Equal(t, restored, pool.ReservationSnapshot())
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

func TestDiskReplayMetadataSupplementIsRetryableOrTerminal(t *testing.T) {
	metadata := &data.PacketMetadata{}
	cost, err := grpcadapter.MetadataReservationBytes(metadata)
	require.NoError(t, err)
	wire := &data.PacketBatch{Packets: []*data.CapturedPacket{
		{Data: []byte{1}, Metadata: metadata},
		{Data: []byte{2}},
		{Data: []byte{3}, Metadata: metadata},
	}}
	total := 2*cost + 3
	for _, transient := range []bool{true, false} {
		name, limit := "permanent", total-1
		if transient {
			name, limit = "transient", total
		}
		t.Run(name, func(t *testing.T) {
			pool := payloadbudget.New(limit)
			m := New(Config{BatchSize: 3, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			require.NoError(t, m.diskBuffer.Write(wire))
			before := m.diskBuffer.GetMetrics()
			var other *payloadbudget.Lease
			if transient {
				var err error
				other, err = pool.TryAcquire(nil, []byte{1})
				require.NoError(t, err)
				defer other.Release()
			}
			batch, settled, err := m.readBudgetedDiskBatch()
			require.Nil(t, batch)
			if transient {
				require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
				require.ErrorIs(t, err, payloadbudget.ErrFull)
				require.Zero(t, settled.PacketProducts)
				require.Equal(t, before, m.diskBuffer.GetMetrics())
				require.EqualValues(t, 1, pool.Snapshot().Bytes)
				other.Release()
				batch, settled, err = m.readBudgetedDiskBatch()
				require.NoError(t, err)
				require.Zero(t, settled.PacketProducts)
				require.Equal(t, total, pool.Snapshot().Bytes)
				require.Equal(t, 2*cost, pool.ReservationSnapshot().MetadataBytes)
				require.NotNil(t, batch.Packets[0].Metadata)
				require.Nil(t, batch.Packets[1].Metadata)
				require.NotNil(t, batch.Packets[2].Metadata)
				require.True(t, batch.Packets[2].Stages.Has(pipeline.StageAnalyzed))
				batch.ReleaseForwardingPayload()
			} else {
				require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
				require.EqualValues(t, 3, settled.PacketProducts)
			}
			require.Zero(t, pool.Snapshot().Bytes)
			batch, settled, err = m.readBudgetedDiskBatch()
			require.NoError(t, err)
			require.Nil(t, batch)
			require.Zero(t, settled.PacketProducts)
		})
	}
}

func TestDiskOverflowRetainsLocalProofMetadataUntilReplayRelease(t *testing.T) {
	pool := payloadbudget.New(32768)
	m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	id := "original selector"
	token := [32]byte{42}
	proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{id: token}}
	packet := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3}, MatchedFilterIDs: []string{id}, DirectMatchedFilterIDs: []string{id}, LocalSelection: proof}
	require.NoError(t, packet.ReserveForwardingPayload(pool))
	m.writeBatchToDisk(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}})
	held := pool.ReservationSnapshot().MetadataBytes
	require.Greater(t, held, uint64(len(id)+len(token)))
	proofCost := proof.RetainedBytes()
	delete(proof.Direct, id)
	before := m.diskBuffer.GetMetrics()
	holder, err := pool.TryCredit(pool.Snapshot().Limit - held)
	require.NoError(t, err)
	batch, settled, err := m.readBudgetedDiskBatch()
	require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
	require.Nil(t, batch)
	require.Equal(t, buffer.Settlement{}, settled)
	require.Equal(t, before, m.diskBuffer.GetMetrics())
	require.Equal(t, held, pool.ReservationSnapshot().MetadataBytes)
	holder.Close()
	batch, settled, err = m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.Equal(t, buffer.Settlement{}, settled)
	require.Equal(t, token, batch.Packets[0].LocalSelection.Direct[id])
	require.Equal(t, proofCost+2*uint64(unsafe.Sizeof("")), pool.ReservationSnapshot().MetadataBytes)
	for key := range batch.Packets[0].LocalSelection.Direct {
		require.Same(t, unsafe.StringData(key), unsafe.StringData(batch.Packets[0].MatchedFilterIDs[0]))
	}
	batch.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestDiskReplayAccountsHeadAndTailProofsBeforeRetry(t *testing.T) {
	proofs := []*pipeline.LocalSelectionProof{{Direct: pipeline.SelectionTokenSet{"rule": {1}}}}
	tail := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{2}}}}
	probe := payloadbudget.New(32768)
	b, err := buffer.New(buffer.Config{Dir: t.TempDir(), ForwardingPayloadPool: probe})
	require.NoError(t, err)
	require.NoError(t, b.WriteWithSelection(tail, proofs))
	sidecar := probe.ReservationSnapshot().MetadataBytes
	require.NoError(t, b.Close())
	require.Zero(t, probe.Snapshot().Bytes)
	for _, supplement := range []bool{false, true} {
		head := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: make([]byte, 128)}}}
		headroom := 3 * uint64(proto.Size(head))
		name := "prefix"
		if supplement {
			name = "normalized metadata"
			head.Packets[0] = &data.CapturedPacket{Data: []byte{1}, Metadata: &data.PacketMetadata{}}
			cost, err := grpcadapter.MetadataReservationBytes(head.Packets[0].Metadata)
			require.NoError(t, err)
			headroom = 1 + cost
			require.Greater(t, headroom, 3*uint64(proto.Size(head)))
		}
		t.Run(name, func(t *testing.T) {
			pool := payloadbudget.New(2*sidecar + headroom - 1)
			m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			require.NoError(t, m.diskBuffer.WriteWithSelection(head, proofs))
			require.NoError(t, m.diskBuffer.WriteWithSelection(tail, proofs))
			require.Equal(t, 2*sidecar, pool.ReservationSnapshot().MetadataBytes)
			batch, settled, err := m.readBudgetedDiskBatch()
			require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
			require.Nil(t, batch)
			require.Equal(t, buffer.Settlement{PacketProducts: 1}, settled)
			require.Equal(t, sidecar, pool.ReservationSnapshot().MetadataBytes)
			batch, settled, err = m.readBudgetedDiskBatch()
			require.NoError(t, err)
			require.Equal(t, buffer.Settlement{}, settled)
			require.Equal(t, []byte{2}, batch.Packets[0].Data)
			batch.ReleaseForwardingPayload()
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}

func TestDiskReplayFundsFilterAttributionBeforeUnlink(t *testing.T) {
	// Compact repeated strings in the verified wire record expand into a
	// substantially larger descriptor array shared across the native fields.
	ids := make([]string, 64)
	for i := range ids {
		ids[i] = "x"
	}
	wire := &data.PacketBatch{Packets: []*data.CapturedPacket{{
		Data: []byte{1}, MatchedFilterIds: ids, InheritedMatchedFilterIds: ids,
	}}}
	charge := uint64(2*len(ids))*uint64(unsafe.Sizeof("")) + 1
	for _, transient := range []bool{false, true} {
		t.Run(map[bool]string{false: "too large", true: "retry"}[transient], func(t *testing.T) {
			limit := charge
			if transient {
				limit++
			}
			pool := payloadbudget.New(limit)
			m := New(Config{BatchSize: 1, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			require.NoError(t, m.diskBuffer.Write(wire))
			var other *payloadbudget.MetadataCredit
			if transient {
				var err error
				other, err = pool.TryMetadataCredit(1)
				require.NoError(t, err)
			}
			batch, settled, err := m.readBudgetedDiskBatch()
			require.Nil(t, batch)
			if transient {
				require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
				require.Equal(t, buffer.Settlement{}, settled)
				require.EqualValues(t, 1, pool.Snapshot().Bytes)
				other.Close()
				batch, settled, err = m.readBudgetedDiskBatch()
				require.NoError(t, err)
				require.Equal(t, buffer.Settlement{}, settled)
				require.Equal(t, charge, pool.ReservationSnapshot().MetadataBytes)
				require.Equal(t, ids, batch.Packets[0].InheritedMatchedFilterIDs)
				require.Same(t, unsafe.StringData(batch.Packets[0].MatchedFilterIDs[0]), unsafe.StringData(batch.Packets[0].InheritedMatchedFilterIDs[0]))
				batch.ReleaseForwardingPayload()
			} else {
				require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
				require.EqualValues(t, 1, settled.PacketProducts)
			}
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}
