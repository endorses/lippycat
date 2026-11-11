//go:build hunter || all

package forwarding

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func boundaryManager(t *testing.T, provenance bool, allowed *atomic.Bool) *Manager {
	t.Helper()
	return New(Config{BatchSize: 10, RequireCaptureProvenance: provenance, CaptureAllowed: func(time.Time) bool { return allowed.Load() }, InitialCapturePolicy: []byte("original"), BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, t.Context(), nil)
}

func TestRetiredObservedBoundaryRejectsResumedAuthority(t *testing.T) {
	for _, provenance := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "provenance"}[provenance], func(t *testing.T) {
			var allowed atomic.Bool
			allowed.Store(true)
			m := boundaryManager(t, provenance, &allowed)
			generation := m.captureGeneration
			mutations := 0
			require.True(t, m.WithObservedCaptureBoundary(generation, func() bool { mutations++; return true }))
			allowed.Store(false)
			require.NoError(t, m.Close())
			allowed.Store(true) // A successor can renew the shared authority, never this producer.
			require.False(t, m.WithObservedCaptureBoundary(generation, func() bool { mutations++; return true }))
			require.False(t, m.WithObservedCaptureBoundary(0, func() bool { mutations++; return true }))
			require.Equal(t, 1, mutations)
			require.EqualValues(t, 2, m.statsCollector.GetDropped(), "legacy callback refusals retain callback units")
			collector := m.statsCollector.(*stats.Collector)
			require.Zero(t, collector.GetRetirementDiscards())
			require.Zero(t, collector.GetBatchQueueRefusedPacketProducts())
		})
	}
}

func TestRetiredPolicyBoundariesCannotMutate(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m := boundaryManager(t, true, &allowed)
	generation := m.captureGeneration
	require.NoError(t, m.Close())
	mutations := 0
	apply := func() error { mutations++; return nil }
	require.ErrorIs(t, m.ApplyCapturePolicy([]byte("replacement"), apply), ErrCaptureProvenance)
	require.ErrorIs(t, m.ApplySelectionPolicy(apply), ErrCaptureProvenance)
	require.ErrorIs(t, m.ApplySelectionPolicy(nil), ErrCaptureProvenance)
	require.ErrorIs(t, m.WithCaptureBoundary(apply), ErrCaptureProvenance)
	require.Zero(t, mutations)
	require.Equal(t, generation, m.captureGeneration)
	require.Equal(t, []byte("original"), m.capturePolicy)
	require.Zero(t, m.batchSequence, "closed policy calls do not seal another batch")
}

func TestCloseJoinsAuthorizedObservedMutation(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m := boundaryManager(t, false, &allowed)
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	mutationDone := make(chan bool, 1)
	var mutated atomic.Bool
	go func() {
		mutationDone <- m.WithObservedCaptureBoundary(0, func() bool { close(entered); <-release; mutated.Store(true); return true })
	}()
	<-entered
	closeStarted, closed := make(chan struct{}), make(chan error, 1)
	go func() { close(closeStarted); closed <- m.Close() }()
	<-closeStarted
	select {
	case <-closed:
		t.Fatal("Close returned before authorized state mutation finished")
	case <-time.After(20 * time.Millisecond):
	}
	releaseOnce()
	require.True(t, <-mutationDone)
	require.NoError(t, <-closed)
	require.True(t, mutated.Load())
	require.False(t, m.WithObservedCaptureBoundary(0, func() bool { t.Error("retired mutation ran"); return true }))
}

func TestCloseDoesNotHoldProcessingWhileJoiningSealRelease(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m := boundaryManager(t, false, &allowed)
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	hookResult := make(chan bool, 1)
	_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() {
		close(entered)
		<-release
		hookResult <- m.WithObservedCaptureBoundary(0, func() bool { return true })
	}})
	require.NoError(t, err)
	sealed := make(chan struct{})
	go func() { m.SendBatch(); close(sealed) }()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	require.Eventually(t, func() bool { m.batchMu.Lock(); defer m.batchMu.Unlock(); return m.batchClosed }, time.Second, time.Millisecond)
	releaseOnce()
	select {
	case accepted := <-hookResult:
		require.False(t, accepted)
	case <-time.After(time.Second):
		t.Fatal("Close retained processing lock while waiting for seal hook")
	}
	<-sealed
	require.NoError(t, <-closed)
}

func TestCloseSelectionReleaseCanReenterRetiredBoundaries(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m := boundaryManager(t, false, &allowed)
	releases := 0
	_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() {
		releases++
		require.NoError(t, m.Close())
		require.ErrorIs(t, m.WithCaptureBoundary(func() error { t.Error("retired release mutation ran"); return nil }), ErrCaptureProvenance)
		m.SendBatch()
	}})
	require.NoError(t, err)
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close ran selection release under a boundary lock")
	}
	require.NoError(t, m.Close())
	require.Equal(t, 1, releases)
	require.EqualValues(t, 1, m.statsCollector.(*stats.Collector).GetRetirementDiscards())
}

func TestRetiredCaptureConsumerDoesNotInvokePacketDerivedState(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 2)
	defer buffer.Close()
	var derived atomic.Int32
	m := New(Config{BatchSize: 10, BatchTimeout: time.Hour, BatchSink: func(*pipeline.PacketBatch) error { return nil }, LearnedCapture: func(capture.PacketInfo) (*pipeline.PacketEnvelope, error) { derived.Add(1); return nil, nil }}, stats.New(), testPacketBufferProvider{buffer: buffer}, t.Context(), nil)
	require.NoError(t, m.Close())
	require.True(t, buffer.Send(sipPacketInfo(t)))
	var wg sync.WaitGroup
	wg.Add(1)
	go m.ForwardPackets(&wg)
	select {
	case <-m.ProductionDone():
	case <-time.After(time.Second):
		t.Fatal("retired consumer did not leave shared buffer")
	}
	wg.Wait()
	require.Zero(t, derived.Load())
	require.EqualValues(t, 1, m.statsCollector.GetDropped(), "the dequeued original is settled without processing")
	require.EqualValues(t, 1, m.statsCollector.(*stats.Collector).GetCaptureQueueRetiredPacketProducts())
	require.Zero(t, m.statsCollector.(*stats.Collector).GetRetirementDiscards())
}
