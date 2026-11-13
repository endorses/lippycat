//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type finitePassFactory struct {
	stats *stats.Collector
	queue chan *pipeline.PacketBatch
}

func (f *finitePassFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	owner := forwarding.New(forwarding.Config{ExternalProducer: true, DeferAdmission: true, BatchSize: 1, BatchTimeout: time.Hour, InitialCapturePolicy: []byte("same-original-authority")}, f.stats, nil, ctx, f.queue)
	owner.SetStream(stream)
	return owner
}
func finitePassConnection(t *testing.T, handler func(*data.StreamControl), allowed *atomic.Bool, options ...func(*Config)) (*Manager, *candidateProcessor) {
	t.Helper()
	peer := &candidateProcessor{packetBatches: make(chan *data.PacketBatch, 4)}
	address := startCandidate(t, peer)
	ctx, cancel := context.WithCancel(t.Context())
	factory := &finitePassFactory{stats: stats.New(), queue: make(chan *pipeline.PacketBatch, 4)}
	cfg := failoverTestConfig(address)
	cfg.CaptureAuthorityAllowed = func(time.Time) bool { return allowed.Load() }
	for _, option := range options {
		option(&cfg)
	}
	m := New(cfg, factory.stats, &mockFilterManager{}, nil, factory, handler)
	var workers sync.WaitGroup
	m.Start(ctx, &workers)
	stopped := make(chan struct{})
	go func() { workers.Wait(); close(stopped) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("packet owner did not stop")
		}
	})
	require.Eventually(t, func() bool { return m.Status().State == "connected" }, time.Second, time.Millisecond)
	return m, peer
}
func TestFinitePacketPassReplacementKeepsRegistrationAndRejectsOldCallbacks(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	old := m.GetForwardingManager()
	sourceCtx := m.sourceContext()
	generation := m.generation.Load()
	registration := m.registration
	before := m.statsCollector.ToProto(0)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	settled, rotated := false, false
	next, err := m.ReplacePacketPass(ctx, func(_ context.Context, got *forwarding.Manager) error {
		require.Same(t, old, got)
		require.NoError(t, sourceCtx.Err())
		settled = true
		return nil
	}, func(context.Context) error {
		require.True(t, settled)
		select {
		case <-old.ProductionDone():
		default:
			t.Error("rotation overtook old payload consumer join")
		}
		require.Error(t, old.WithCaptureBoundary(func() error { t.Error("old callback mutated protocol state"); return nil }))
		rotated = true
		return nil
	})
	require.NoError(t, err)
	require.True(t, rotated)
	require.NotSame(t, old, next)
	require.Same(t, next, m.GetForwardingManager())
	require.Same(t, sourceCtx, m.sourceContext())
	require.Same(t, registration, m.registration)
	require.Equal(t, generation, m.generation.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 2, peer.probes.Load())
	require.Equal(t, before.CounterEpoch, m.statsCollector.ToProto(0).CounterEpoch)
	require.Equal(t, "connected", m.Status().State)
	// The operation's deadline does not own the accepted replacement lifetime.
	cancel()
	require.NoError(t, m.packetPassSnapshot().ctx.Err())
	require.NoError(t, next.WithCaptureBoundary(func() error { return nil }))
	require.Error(t, old.WithCaptureBoundary(func() error { t.Error("stale callback reached successor"); return nil }))
}

func TestFinitePacketPassReplacementJoinsOldControlBeforeRotation(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	var calls atomic.Int32
	m, peer := finitePassConnection(t, func(*data.StreamControl) { calls.Add(1); close(entered); <-release }, &allowed)
	old := m.GetForwardingManager()
	_, err := old.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1}})
	require.NoError(t, err)
	old.SendBatch()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("old stream control did not enter callback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	settling, rotated := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { close(settling); return nil }, func(context.Context) error { close(rotated); return nil })
		done <- err
	}()
	<-settling
	select {
	case <-rotated:
		t.Fatal("rotation overtook an old receiver callback")
	default:
	}
	require.EqualValues(t, 1, peer.probes.Load())
	releaseOnce()
	require.NoError(t, <-done)
	require.EqualValues(t, 1, calls.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 2, peer.probes.Load())
}

func TestFinitePacketPassReplacementDoesNotRefreshExpiredAuthority(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	rotated := false
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { allowed.Store(false); return nil }, func(context.Context) error { rotated = true; return nil })
	require.ErrorContains(t, err, "capture authority expired")
	require.False(t, rotated)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	require.Equal(t, "terminal", m.Status().State)
}

func TestFinitePacketPassRotationFailureIsTerminalWithoutRegistrationRetry(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	failure := errors.New("identity checkpoint failed")
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { return failure })
	require.ErrorIs(t, err, failure)
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
}

func TestFinitePacketPassDeadlineBeforeBoundaryDoesNotMutateRegistration(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	m.packetTransitionMu.Lock()
	defer m.packetTransitionMu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	ctx, deadlineCancel := context.WithTimeout(ctx, time.Second)
	defer deadlineCancel()
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(entered)
		_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error {
			t.Error("unacquired boundary invoked settlement")
			return nil
		}, func(context.Context) error { t.Error("unacquired boundary invoked rotation"); return nil })
		done <- err
	}()
	<-entered
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.Equal(t, "connected", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
}

func TestFinitePacketPassReadinessFailureNeverReleasesReplacementAdmission(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	// An immutable custom opener fails the second ingress setup without changing
	// the authenticated registration or touching management RPCs.
	m.packetOperationMu.Lock()
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return nil, errors.New("replacement ingress rejected")
	}
	m.packetOperationMu.Unlock()
	old := m.GetForwardingManager()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	rotations := 0
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { rotations++; return nil })
	require.ErrorContains(t, err, "replacement ingress rejected")
	require.Equal(t, 1, rotations)
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	require.Error(t, old.WithCaptureBoundary(func() error { t.Error("old pass reopened after readiness failure"); return nil }))
}

func TestFinitePacketPassSetupDeadlineReachesCustomOpenerAndJoins(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	m, peer := finitePassConnection(t, nil, &allowed)
	old := m.GetForwardingManager()
	entered, exited := make(chan struct{}), make(chan struct{})
	m.config.OpenPacketStream = func(lifetime, setup context.Context, _ grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		defer close(exited)
		close(entered)
		<-setup.Done()
		return nil, setup.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { return nil })
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("replacement opener did not start")
	}
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(3 * time.Second):
		t.Fatal("replacement ignored its setup context deadline")
	}
	select {
	case <-exited:
	default:
		t.Fatal("replacement returned before setup opener joined")
	}
	require.Equal(t, "terminal", m.Status().State)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	require.Error(t, old.WithCaptureBoundary(func() error { t.Error("failed replacement admitted old capture"); return nil }))
}
