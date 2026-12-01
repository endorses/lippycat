//go:build hunter || all

package forwarding

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/buffer"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchCapturePolicyBudgetSurvivesPublicationAndSenderReplacement(t *testing.T) {
	pool := payloadbudget.New(17)
	queue := make(chan *pipeline.PacketBatch, 2)
	firstPolicy := []byte("first")
	m := New(Config{BatchSize: 2, DeferAdmission: true, InitialCapturePolicy: firstPolicy, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), queue)
	firstPolicy[0] = 'X'
	require.False(t, m.AddPacketToBatch(&pipeline.PacketEnvelope{Data: []byte{1, 2}}))
	require.EqualValues(t, 7, pool.Snapshot().Bytes)
	require.True(t, m.AddPacketToBatch(&pipeline.PacketEnvelope{Data: []byte{3, 4}}))
	require.EqualValues(t, 9, pool.Snapshot().Bytes)
	nextPolicy := []byte("next")
	require.NoError(t, m.ApplyCapturePolicy(nextPolicy, func() error { return nil }))
	nextPolicy[0] = 'X'
	_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{5, 6, 7, 8}})
	require.NoError(t, err)
	m.SendBatch()
	require.EqualValues(t, 17, pool.Snapshot().Bytes)
	_, err = m.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{9}})
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	require.EqualValues(t, 17, pool.Snapshot().Bytes)
	require.NoError(t, m.Close())
	first, second := <-queue, <-queue
	require.Equal(t, []byte("first"), first.SignedCapturePolicy)
	require.Equal(t, []byte("next"), second.SignedCapturePolicy)
	sender := New(Config{BatchSize: 1, DeferAdmission: true, ForwardingPayloadPool: pool}, &flowStats{}, nil, t.Context(), queue)
	defer func() { require.NoError(t, sender.Close()) }()
	require.True(t, sender.sendBatch(first))
	require.EqualValues(t, 8, pool.Snapshot().Bytes)
	require.True(t, sender.sendBatch(second))
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestBatchCapturePolicyBudgetDetachesAtSynchronousSink(t *testing.T) {
	pool := payloadbudget.New(10)
	calls := 0
	m := New(Config{BatchSize: 1, InitialCapturePolicy: []byte("abcd"), ForwardingPayloadPool: pool,
		BatchSink: func(b *pipeline.PacketBatch) error {
			calls++
			require.EqualValues(t, 10, pool.Snapshot().Bytes)
			require.Equal(t, []byte("abcd"), b.SignedCapturePolicy)
			b.SignedCapturePolicy[0] = 'X'
			return errors.New("sink refused")
		}}, &flowStats{}, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	for range 2 {
		require.True(t, m.AddPacketToBatch(&pipeline.PacketEnvelope{Data: make([]byte, 6)}))
		m.SendBatch()
		require.Zero(t, pool.Snapshot().Bytes)
	}
	require.Equal(t, 2, calls)
}

func TestBatchCapturePolicyBudgetDiskReplayHoldsDecodedPolicy(t *testing.T) {
	pool := payloadbudget.New(4096)
	policy, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{ProtocolVersion: 1, Revision: 1}, Signature: []byte("signature")})
	require.NoError(t, err)
	m := New(Config{BatchSize: 1, InitialCapturePolicy: policy, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	require.True(t, m.AddPacketToBatch(&pipeline.PacketEnvelope{Data: make([]byte, 40)}))
	m.SendBatch()
	require.Zero(t, pool.Snapshot().Bytes)
	holder, err := pool.TryCredit(4096)
	require.NoError(t, err)
	_, _, err = m.readBudgetedDiskBatch()
	require.ErrorIs(t, err, buffer.ErrReadAdmissionDeferred)
	holder.Close()
	batch, _, err := m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.Equal(t, policy, batch.SignedCapturePolicy)
	require.EqualValues(t, 40+len(policy), pool.Snapshot().Bytes)
	batch.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestBatchCapturePolicyBudgetFiniteFirstRecordDoesNotWaitForItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		policy := []byte("owner")
		first := replayQueuePacket(t, 1)
		pool := payloadbudget.New(uint64(len(first.Data) + len(policy) - 1))
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		m := New(Config{BatchSize: 1, InitialCapturePolicy: policy, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, stats.New(), nil, t.Context(), queue.batches)
		defer func() { require.NoError(t, m.Close()) }()
		first.Source.CapturePolicyGeneration = m.captureGeneration
		started := time.Now()
		err := m.PublishDetachedRetainedPacket(t.Context(), first, nil)
		require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
		require.Zero(t, time.Since(started))
		require.Empty(t, queue.batches)
		require.Zero(t, pool.Snapshot().Bytes)
	})
}

func TestBatchCapturePolicyBudgetFiniteWaitAndDiscardPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		policy := []byte("owner")
		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		pool := payloadbudget.New(uint64(len(first.Data) + len(policy)))
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		m := New(Config{BatchSize: 8, InitialCapturePolicy: policy, FiniteReplayQueue: queue, ForwardingPayloadPool: pool}, stats.New(), nil, t.Context(), queue.batches)
		defer func() { require.NoError(t, m.Close()) }()
		first.Source.CapturePolicyGeneration = m.captureGeneration
		second.Source.CapturePolicyGeneration = m.captureGeneration
		require.NoError(t, m.PublishDetachedRetainedPacket(t.Context(), first, nil))
		done := make(chan error, 1)
		go func() { done <- m.PublishDetachedRetainedPacket(t.Context(), second, nil) }()
		synctest.Wait()
		require.Empty(t, done)
		require.Len(t, queue.batches, 1)
		require.NoError(t, m.WithCaptureBoundary(func() error { return nil }))
		held := <-queue.batches
		queue.notifyDequeue()
		held.ReleaseForwardingPayload()
		require.NoError(t, <-done)
		m.SendBatch()
		queue.preservePending(<-queue.batches, nil)
		require.EqualValues(t, len(second.Data)+len(policy), pool.Snapshot().Bytes)
		require.EqualValues(t, 1, queue.DiscardPending())
		require.Zero(t, pool.Snapshot().Bytes)
	})
}
