package source

import (
	"context"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
)

func sourceHolding(t *testing.T, s *LocalSource, kind data.PacketHoldingKind) *data.PacketHoldingObservation {
	t.Helper()
	for _, h := range s.Stats().PacketQueues.Holdings {
		if h.Kind == kind {
			return h
		}
	}
	return nil
}
func TestNativeStagingConsumerHoldingsFollowActualOwnership(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ForwardingPayloadBytes: 1024, BatchSize: 2, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	raw := []byte("shared payload")
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: raw}, nil, nil, nil)
	staging := sourceHolding(t, s, 1)
	require.EqualValues(t, 1, staging.PacketProducts)
	require.EqualValues(t, 2, *staging.PacketCapacity)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: raw}, nil, nil, nil)
	batch := <-s.Batches()
	require.Zero(t, sourceHolding(t, s, 1).PacketProducts)
	require.Nil(t, sourceHolding(t, s, 5))
	require.EqualValues(t, len(raw), s.Stats().PacketQueues.ForwardingPayload.BackingBytes, "shared original backing is not doubled by role refs")
	batch.RunBeforeProcess()
	consumer := sourceHolding(t, s, 5)
	require.EqualValues(t, 2, consumer.PacketProducts)
	require.EqualValues(t, 1, consumer.BatchSlots)
	require.Nil(t, consumer.BatchCapacity)
	batch.RunBeforeProcess()
	require.EqualValues(t, 1, sourceHolding(t, s, 5).ActiveOwners)
	batch.AfterProcess = append(batch.AfterProcess, func() {
		require.NotNil(t, sourceHolding(t, s, 5), "native callback still belongs to actual consumer completion")
	})
	batch.RunAfterProcess()
	batch.RunAfterProcess()
	require.Nil(t, sourceHolding(t, s, 5))
	require.Zero(t, s.Stats().PacketQueues.ForwardingPayload.ReservedBytes)
	require.EqualValues(t, 2, consumer.PacketProducts, "detached old observation remains immutable")
}

func TestNativeConsumerHoldingSurvivesConcurrentReleaseDuringCompletion(t *testing.T) {
	s := payloadSource(t, 1024)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("payload")}, nil, nil, nil)
	batch := <-s.Batches()
	batch.RunBeforeProcess()
	entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	batch.AfterProcess = append(batch.AfterProcess, func() { close(entered); <-release; require.NotNil(t, sourceHolding(t, s, 5)) })
	go func() { batch.RunAfterProcess(); close(joined) }()
	<-entered
	// RunAfterProcess has released payload bytes but retains the actual completion
	// owner. Concurrent idempotent payload retirement cannot end that callback.
	done := make(chan struct{})
	go func() { batch.ReleaseForwardingPayloads(); close(done) }()
	<-done
	require.NotNil(t, sourceHolding(t, s, 5))
	require.Zero(t, s.Stats().PacketQueues.ForwardingPayload.ReservedBytes)
	close(release)
	<-joined
	require.Nil(t, sourceHolding(t, s, 5))
}

func TestFiniteProducerStagingCoversDetachedFullChannelHandoff(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"not-opened.pcap"}, ForwardingPayloadBytes: 1024, BatchSize: 1, BatchBuffer: 1})
	s.ctx = ctx
	t.Cleanup(s.radiusProcessor.Close)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("first")}, nil, nil, nil)
	require.Len(t, s.batches, 1)
	checked, joined := make(chan struct{}), make(chan struct{})
	var once sync.Once
	go func() {
		s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("second")}, nil, nil, func(*pipeline.PacketEnvelope) bool { once.Do(func() { close(checked) }); return true })
		close(joined)
	}()
	t.Cleanup(func() {
		cancel()
		<-joined
		for {
			select {
			case batch := <-s.batches:
				batch.RunAfterProcess()
			default:
				return
			}
		}
	})
	<-checked
	observed := s.Stats().PacketQueues
	holding := sourceHolding(t, s, 1)
	require.Positive(t, holding.PacketProducts, "sealed finite batch is still producer staging until channel admission")
	require.EqualValues(t, len("firstsecond"), observed.ForwardingPayload.BackingBytes)
	select {
	case <-joined:
		t.Fatal("full channel cannot admit second batch")
	default:
	}
	first := <-s.Batches()
	first.RunAfterProcess()
	<-joined
	second := <-s.Batches()
	second.RunBeforeProcess()
	second.RunAfterProcess()
	require.Zero(t, sourceHolding(t, s, 1).PacketProducts)
	require.EqualValues(t, 1, sourceHolding(t, s, 1).ActiveOwners)
	require.Zero(t, s.Stats().PacketQueues.ForwardingPayload.ReservedBytes)
}
