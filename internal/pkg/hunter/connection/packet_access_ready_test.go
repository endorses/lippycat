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
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type packetReadyTrace struct {
	mu    sync.Mutex
	steps []string
}

func (t *packetReadyTrace) add(step string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.steps = append(t.steps, step)
}
func (t *packetReadyTrace) snapshot() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.steps...)
}

type packetReadyFilters struct {
	mockFilterManager
	trace *packetReadyTrace
	calls atomic.Int32
}

func (f *packetReadyFilters) InitializePolicy(context.Context, grpc.ClientConnInterface) error {
	f.calls.Add(1)
	f.trace.add("policy")
	return nil
}
func (f *packetReadyFilters) SetInitialFilters([]*management.Filter) error {
	f.trace.add("filters")
	return nil
}
func (f *packetReadyFilters) ApplyPendingInitial() { f.trace.add("pending") }

type packetReadyFactory struct {
	finitePassFactory
	trace *packetReadyTrace
	calls atomic.Int32
}

func (f *packetReadyFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	f.calls.Add(1)
	f.trace.add("factory")
	return f.finitePassFactory.CreateForwardingManager(ctx, stream)
}

func newPacketReadyManager(t *testing.T, cfg Config, trace *packetReadyTrace) (*Manager, *packetReadyFilters, *packetReadyFactory) {
	t.Helper()
	filters := &packetReadyFilters{trace: trace}
	factory := &packetReadyFactory{finitePassFactory: finitePassFactory{stats: stats.New(), queue: make(chan *pipeline.PacketBatch, 4)}, trace: trace}
	m := New(cfg, factory.stats, filters, nil, factory, nil)
	return m, filters, factory
}

func runPacketReadyManager(t *testing.T, m *Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	m.Start(ctx, &workers)
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("packet readiness workers did not join")
		}
	})
}

func TestPacketAccessReadyRunsAfterAuthenticationBeforePolicyAndFactory(t *testing.T) {
	peer := &candidateProcessor{}
	address := startCandidate(t, peer)
	trace := new(packetReadyTrace)
	cfg := failoverTestConfig(address)
	cfg.Failover.AttemptTimeout = time.Second
	cfg.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
		trace.add("prepare")
		return PacketAccessAttempt{
			Authenticate: func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error) {
				if peer.probes.Load() != 1 {
					return "", errors.New("authentication overtook packet readiness")
				}
				trace.add("authenticate")
				return "", nil
			},
			Accepted: func() error { trace.add("accepted"); return nil },
		}, nil
	}
	var callbackContext context.Context
	setupContexts := make(chan context.Context, 1)
	cfg.OpenPacketStream = func(lifetime, setup context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		setupContexts <- setup
		return data.NewDataServiceClient(conn).StreamPackets(lifetime)
	}
	cfg.PacketAccessReady = func(ctx context.Context) error {
		if ctx != <-setupContexts {
			return errors.New("packet readiness did not capture the original setup context")
		}
		if _, bounded := ctx.Deadline(); !bounded {
			return errors.New("packet readiness has no setup deadline")
		}
		callbackContext = ctx
		trace.add("ready")
		return nil
	}
	m, _, factory := newPacketReadyManager(t, cfg, trace)
	runPacketReadyManager(t, m)
	awaitActive(t, m, address)
	require.Equal(t, []string{"prepare", "authenticate", "accepted", "ready", "policy", "filters", "factory", "pending"}, trace.snapshot())
	require.EqualValues(t, 1, factory.calls.Load())
	require.NotNil(t, callbackContext)
	require.ErrorIs(t, callbackContext.Err(), context.Canceled, "setup ends without canceling the accepted packet pass")
	require.NoError(t, m.packetPassSnapshot().ctx.Err())
	// Observe the buffered readiness without consuming the application's lane.
	require.Eventually(t, func() bool { return len(m.modeReady) == 1 }, time.Second, time.Millisecond)
}

func TestPacketAccessReadyCancellationJoinsBeforeSuccessor(t *testing.T) {
	peer := &candidateProcessor{}
	address := startCandidate(t, peer)
	trace := new(packetReadyTrace)
	cfg := failoverTestConfig(address)
	cfg.Failover.AttemptTimeout = 100 * time.Millisecond
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var calls atomic.Int32
	setups := make(chan context.Context, 4)
	cfg.OpenPacketStream = func(lifetime, setup context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		setups <- setup
		return data.NewDataServiceClient(conn).StreamPackets(lifetime)
	}
	cfg.PacketAccessReady = func(ctx context.Context) error {
		if ctx != <-setups {
			return errors.New("deferred callback read a replacement setup context")
		}
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release // Model final native cleanup that must join before replacement.
			return ctx.Err()
		}
		return nil
	}
	m, filters, factory := newPacketReadyManager(t, cfg, trace)
	runPacketReadyManager(t, m)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("native setup did not start")
	}
	registrationsBeforeCleanup := peer.registrations.Load()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("native setup did not receive cancellation")
	}
	require.EqualValues(t, 1, calls.Load())
	require.Equal(t, registrationsBeforeCleanup, peer.registrations.Load(), "successor cannot overtake native setup cleanup")
	require.Zero(t, filters.calls.Load())
	require.Zero(t, factory.calls.Load())
	require.Nil(t, m.GetForwardingManager())
	require.Empty(t, m.modeReady)
	unblock()
	awaitActive(t, m, address)
	require.EqualValues(t, 2, calls.Load())
	require.Equal(t, registrationsBeforeCleanup+1, peer.registrations.Load())
	require.EqualValues(t, 1, filters.calls.Load())
	require.EqualValues(t, 1, factory.calls.Load())
	require.Eventually(t, func() bool { return len(m.modeReady) == 1 }, time.Second, time.Millisecond)
}

func TestPacketAccessReadyFailurePreservesCauseWithoutPolicyOrAdmission(t *testing.T) {
	peer := &candidateProcessor{}
	address := startCandidate(t, peer)
	cfg := failoverTestConfig(address)
	cause := errors.New("native setup failed")
	cfg.PacketAccessReady = func(ctx context.Context) error {
		if _, bounded := ctx.Deadline(); !bounded {
			return errors.New("missing setup budget")
		}
		return cause
	}
	m, filters, factory := newPacketReadyManager(t, cfg, new(packetReadyTrace))
	m.ctx, m.cancel = context.WithCancel(t.Context())
	m.connCtx, m.connCancel = context.WithCancel(m.ctx)
	m.generation.Store(1)
	m.endpoint = cfg.Processors[0]
	require.True(t, m.beginSourceSetup())
	setup, cancel := context.WithTimeout(m.connCtx, time.Second)
	defer cancel()
	m.setupCtx = setup
	t.Cleanup(func() { m.cleanup(); m.cancel() })
	err := m.connectAndRegister()
	require.ErrorIs(t, err, cause)
	require.EqualValues(t, 1, peer.probes.Load(), "validated ingress readiness precedes native construction")
	require.Zero(t, filters.calls.Load())
	require.Zero(t, factory.calls.Load(), "without a forwarder there is no admission release")
	require.Nil(t, m.GetForwardingManager())
	require.Empty(t, m.modeReady)
}
