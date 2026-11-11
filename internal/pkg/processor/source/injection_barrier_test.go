package source

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func awaitInjectionBarrierResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("injection barrier did not finish")
		return nil
	}
}
func startInjectionBarrier(ctx context.Context, queue chan InjectedPacket, owner *sipretention.Owner) <-chan error {
	result := make(chan error, 1)
	go func() { result <- DrainTCPInjection(ctx, queue, owner) }()
	return result
}
func receiveInjectionBarrier(t *testing.T, queue <-chan InjectedPacket) InjectedPacket {
	t.Helper()
	select {
	case marker := <-queue:
		return marker
	case <-time.After(5 * time.Second):
		t.Fatal("injection marker did not enqueue")
		return InjectedPacket{}
	}
}
func TestTCPInjectionBarrierPreflightsAndCancellationBeforeEnqueue(t *testing.T) {
	owner := sipretention.New(1, 1)
	require.ErrorIs(t, DrainTCPInjection(t.Context(), make(chan InjectedPacket, 1), owner), sipretention.ErrMetadataFull)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.EqualValues(t, 1, owner.Snapshot().MetadataRejected)
	owner = sipretention.New(1, 1<<20)
	ctx, cancel := context.WithCancel(t.Context())
	queue := make(chan InjectedPacket)
	result := startInjectionBarrier(ctx, queue, owner)
	require.Eventually(t, func() bool { return owner.Snapshot().MetadataBytes == tcpInjectionBarrierBytes }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, awaitInjectionBarrierResult(t, result), context.Canceled)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Empty(t, queue)
	// A canceled caller cannot allocate or enqueue even when output is writable.
	queue = make(chan InjectedPacket, 1)
	require.ErrorIs(t, DrainTCPInjection(ctx, queue, owner), context.Canceled)
	require.Empty(t, queue)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestTCPInjectionBarrierQueuedCancellationKeepsReceiverOwnership(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	ctx, cancel := context.WithCancel(t.Context())
	queue := make(chan InjectedPacket, 1)
	result := startInjectionBarrier(ctx, queue, owner)
	require.Eventually(t, func() bool { return len(queue) == 1 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, awaitInjectionBarrierResult(t, result), context.Canceled)
	require.Equal(t, tcpInjectionBarrierBytes, owner.Snapshot().MetadataBytes, "accepted queue still owns marker")
	marker := receiveInjectionBarrier(t, queue)
	require.True(t, RunInjectionBarrier(marker))
	require.Zero(t, owner.Snapshot().MetadataBytes)
	marker.ReleaseSIPResult()
	require.True(t, RunInjectionBarrier(marker))
	require.Zero(t, owner.Snapshot().MetadataBytes, "completion and retirement are idempotent")
}
func TestTCPInjectionBarrierRetirementAndClosedQueue(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	queue := make(chan InjectedPacket, 1)
	result := startInjectionBarrier(t.Context(), queue, owner)
	marker := receiveInjectionBarrier(t, queue)
	marker.ReleaseSIPResult()
	require.ErrorIs(t, awaitInjectionBarrierResult(t, result), ErrTCPInjectionRetired)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.True(t, RunInjectionBarrier(marker))
	require.ErrorIs(t, marker.injectionBarrier.err, ErrTCPInjectionRetired, "retirement cannot turn into successful processing")
	close(queue)
	require.ErrorIs(t, DrainTCPInjection(t.Context(), queue, owner), ErrTCPInjectionClosed)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Error(t, DrainTCPInjection(t.Context(), nil, owner))
	require.Error(t, DrainTCPInjection(nil, make(chan InjectedPacket), owner))
}
func TestTCPInjectionBarrierAcknowledgedAfterPriorSynchronousProcessing(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	queue := make(chan InjectedPacket, 2)
	s := NewLocalSource(DefaultLocalSourceConfig())
	s.ctx = t.Context()
	s.SetPacketDemand(func() bool { return false })
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	queue <- InjectedPacket{AfterProcess: func() { close(entered); <-resume }}
	go func() {
		defer close(done)
		for injected := range queue {
			s.processTCPInjection(injected)
		}
	}()
	<-entered
	result := startInjectionBarrier(t.Context(), queue, owner)
	require.Eventually(t, func() bool { return len(queue) == 1 }, time.Second, time.Millisecond)
	select {
	case err := <-result:
		t.Fatalf("acknowledged before prior synchronous processing: %v", err)
	default:
	}
	close(resume)
	require.NoError(t, awaitInjectionBarrierResult(t, result))
	close(queue)
	<-done
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, s.Stats().PacketsCaptured)
	require.Zero(t, s.Stats().PacketsForwarded)
	require.Zero(t, s.Stats().PacketsDropped)
	require.Empty(t, s.batches)
}
func TestTCPInjectionBarrierGuardSkipsPacketAndCompletionCallbacks(t *testing.T) {
	queue := make(chan InjectedPacket, 1)
	owner := sipretention.New(1, 1<<20)
	result := startInjectionBarrier(t.Context(), queue, owner)
	marker := receiveInjectionBarrier(t, queue)
	marker.AfterProcess = func() { t.Error("marker ran packet completion callback") }
	// An uninitialized source would panic if marker processing reached packet
	// inspection, selection, output, or statistics paths.
	var s LocalSource
	s.processTCPInjection(marker)
	require.NoError(t, awaitInjectionBarrierResult(t, result))
	require.False(t, RunInjectionBarrier(InjectedPacket{}))
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
func TestTCPInjectionBarrierFiniteReceiverDrainsAfterSourceCancellation(t *testing.T) {
	s := NewLocalSource(DefaultLocalSourceConfig())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.ctx = ctx
	queue := make(chan InjectedPacket, 1)
	s.SetTCPInjectionChannel(queue)
	owner := sipretention.New(1, 1<<20)
	result := startInjectionBarrier(t.Context(), queue, owner)
	require.Eventually(t, func() bool { return len(queue) == 1 }, time.Second, time.Millisecond)
	done := make(chan struct{})
	go func() { defer close(done); s.batchingWorkerLoop(nil, true, true) }()
	require.NoError(t, awaitInjectionBarrierResult(t, result))
	close(queue)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("finite injection receiver did not close")
	}
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, s.Stats().PacketsCaptured)
	require.Zero(t, s.Stats().PacketsForwarded)
	require.Zero(t, s.Stats().PacketsDropped)
	require.Empty(t, s.batches)
}
func TestTCPInjectionBarrierConsumeRetireRaceReleasesOnce(t *testing.T) {
	owner := sipretention.New(1, 1<<20)
	queue := make(chan InjectedPacket, 1)
	result := startInjectionBarrier(t.Context(), queue, owner)
	marker := receiveInjectionBarrier(t, queue)
	var workers sync.WaitGroup
	workers.Add(2)
	go func() { defer workers.Done(); RunInjectionBarrier(marker) }()
	go func() { defer workers.Done(); marker.ReleaseSIPResult() }()
	workers.Wait()
	err := awaitInjectionBarrierResult(t, result)
	require.True(t, err == nil || errors.Is(err, ErrTCPInjectionRetired))
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestTCPInjectionBarrierExactMetadataBoundary(t *testing.T) {
	queue := make(chan InjectedPacket, 1)
	refused := sipretention.New(1, tcpInjectionBarrierBytes-1)
	require.ErrorIs(t, DrainTCPInjection(t.Context(), queue, refused), sipretention.ErrMetadataFull)
	require.Empty(t, queue, "the whole marker and completion signal are preflighted")
	require.Zero(t, refused.Snapshot().MetadataBytes)
	exact := sipretention.New(1, tcpInjectionBarrierBytes)
	result := startInjectionBarrier(t.Context(), queue, exact)
	marker := receiveInjectionBarrier(t, queue)
	require.Equal(t, tcpInjectionBarrierBytes, exact.Snapshot().MetadataBytes)
	require.True(t, RunInjectionBarrier(marker))
	require.NoError(t, awaitInjectionBarrierResult(t, result))
	require.Zero(t, exact.Snapshot().MetadataBytes)
}
