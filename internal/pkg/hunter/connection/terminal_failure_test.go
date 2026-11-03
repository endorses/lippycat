//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestConnectionInvalidConfigurationPublishesTerminalBeforeCancellation(t *testing.T) {
	faults := make(chan error, 2)
	var manager *Manager
	manager = New(Config{OnTerminalError: func(err error) {
		require.NoError(t, manager.ctx.Err(), "callback must precede manager cancellation")
		require.Empty(t, manager.startupError, "run owner latches the cause before negotiation waiters wake")
		require.Equal(t, "terminal", manager.Status().State, "callback runs outside status lock")
		faults <- err
	}}, nil, nil, nil, nil, nil)
	var wg sync.WaitGroup
	manager.Start(t.Context(), &wg)
	wg.Wait()
	first := <-faults
	require.ErrorContains(t, first, "at least one processor")
	_, err := manager.WaitAcceptedMode(t.Context())
	require.Same(t, first, err)
	manager.publishTerminal(errors.New("later fault"))
	manager.setCooldownSelection()
	manager.markStopping()
	require.Equal(t, first.Error(), manager.Status().Reason)
	require.Equal(t, "terminal", manager.Status().State)
	select {
	case err := <-faults:
		t.Fatalf("duplicate notification: %v", err)
	default:
	}
}

func TestConnectionReconnectExhaustionPreservesCandidateCause(t *testing.T) {
	peer := &candidateProcessor{}
	address := startCandidate(t, peer)
	cfg := failoverTestConfig(address)
	cfg.MaxReconnectAttempts = 2
	cause := status.Error(codes.PermissionDenied, "candidate policy refuses authorization")
	cfg.OpenMediaRules = func(context.Context, context.Context, grpc.ClientConnInterface) (func() error, error) {
		return nil, cause
	}
	faults := make(chan error, 2)
	cfg.OnTerminalError = func(err error) { faults <- err }
	manager, stopped := startFailoverManagerWithFilters(t, cfg, nil, &mockFilterManager{})
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("configured exhaustion did not stop manager")
	}
	first := <-faults
	require.ErrorIs(t, first, cause)
	require.ErrorContains(t, first, "after 2 failures")
	require.EqualValues(t, 2, peer.registrations.Load())
	require.Equal(t, "terminal", manager.Status().State)
	_, err := manager.WaitAcceptedMode(t.Context())
	require.Same(t, first, err)
	select {
	case err := <-faults:
		t.Fatalf("duplicate terminal notification: %v", err)
	default:
	}
}

func TestConnectionCandidateAuthorityFailureRemainsRetryable(t *testing.T) {
	bad, good := &candidateProcessor{}, &candidateProcessor{}
	badAddress, goodAddress := startCandidate(t, bad), startCandidate(t, good)
	cfg := failoverTestConfig(badAddress, goodAddress)
	faults := make(chan error, 1)
	cfg.OnTerminalError = func(err error) { faults <- err }
	cfg.OpenMediaRules = func(_ context.Context, _ context.Context, conn grpc.ClientConnInterface) (func() error, error) {
		if conn.(*grpc.ClientConn).Target() == badAddress {
			return nil, status.Error(codes.Unauthenticated, "candidate refused credentials")
		}
		return nil, nil
	}
	manager := startFailoverManager(t, cfg, nil)
	awaitActive(t, manager, goodAddress)
	require.EqualValues(t, 1, bad.registrations.Load())
	select {
	case err := <-faults:
		t.Fatalf("candidate rejection became run terminal: %v", err)
	default:
	}
	manager.Stop()
	require.Eventually(t, func() bool { return manager.Status().State == "stopped" }, time.Second, time.Millisecond)
}

func TestConnectionCommitFailureSurvivesCooldownAndNegotiatingIsVisible(t *testing.T) {
	peer := &candidateProcessor{eventMode: true}
	address := startCandidate(t, peer)
	cfg := failoverTestConfig(address)
	cfg.ForwardMode = "events"
	cfg.Failover.RetryInitial = time.Second
	cfg.Failover.RetryMax = time.Second
	managers := make(chan *Manager, 1)
	var manager *Manager
	negotiating := make(chan string, 1)
	filters := &initializingFilterManager{initialize: func(context.Context, grpc.ClientConnInterface) error {
		manager = <-managers
		negotiating <- manager.Status().State
		return nil
	}}
	replacement := testEventClient(t)
	filters.pending = func() error { manager.SetEventForwarder(replacement); return nil }
	started, _ := startFailoverManagerWithFilters(t, cfg, testEventClient(t), filters)
	managers <- started
	require.Equal(t, "negotiating", <-negotiating)
	require.Eventually(t, func() bool { return started.Status().State == "waiting" }, time.Second, time.Millisecond)
	snapshot := started.Status()
	require.Contains(t, snapshot.Reason, "event ingress setup generation or producer changed")
	require.Empty(t, snapshot.ActiveEndpoint)
	started.setCooldownSelection()
	require.Equal(t, snapshot.Reason, started.Status().Reason)
}

func TestConnectionRegistrationRemainsConnecting(t *testing.T) {
	peer := &candidateProcessor{stallRegistration: true, registrationReleased: make(chan struct{})}
	address := startCandidate(t, peer)
	cfg := failoverTestConfig(address)
	cfg.Failover.AttemptTimeout = time.Second
	manager := startFailoverManager(t, cfg, nil)
	require.Eventually(t, func() bool { return peer.registrations.Load() > 0 }, time.Second, time.Millisecond)
	require.Equal(t, "connecting", manager.Status().State, "lazy gRPC client creation cannot imply completed registration")
	manager.Stop()
	select {
	case <-peer.registrationReleased:
	case <-time.After(time.Second):
		t.Fatal("registration did not cancel")
	}
}

type terminalCleanupFilter struct {
	*mockFilterManager
	block            atomic.Bool
	entered, release chan struct{}
	once             sync.Once
}

func (f *terminalCleanupFilter) PolicyDisconnected() {
	if f.block.Load() {
		f.once.Do(func() { close(f.entered) })
		<-f.release
	}
}

func TestConnectionStoppingCoversCleanupAndStoppedFollowsJoin(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "terminal"}[terminal], func(t *testing.T) {
			address := startCandidate(t, &candidateProcessor{})
			cfg := failoverTestConfig(address)
			cause := errors.New("configured terminal exhaustion cause")
			faults := make(chan error, 1)
			cfg.OnTerminalError = func(err error) { faults <- err }
			filters := &terminalCleanupFilter{mockFilterManager: &mockFilterManager{}, entered: make(chan struct{}), release: make(chan struct{})}
			if terminal {
				filters.block.Store(true)
				cfg.MaxReconnectAttempts = 1
				cfg.OpenMediaRules = func(context.Context, context.Context, grpc.ClientConnInterface) (func() error, error) {
					return nil, cause
				}
			}
			manager, stopped := startFailoverManagerWithFilters(t, cfg, nil, filters)
			release := sync.OnceFunc(func() { close(filters.release) })
			t.Cleanup(release)
			if !terminal {
				awaitActive(t, manager, address)
				filters.block.Store(true)
				manager.Stop()
			}
			select {
			case <-filters.entered:
			case <-time.After(time.Second):
				t.Fatal("cleanup did not reach owner barrier")
			}
			select {
			case <-stopped:
				t.Fatal("waitgroup joined while owner cleanup blocked")
			default:
			}
			want := "stopping"
			var first error
			if terminal {
				want = "terminal"
				first = <-faults
				require.ErrorIs(t, first, cause)
			}
			require.Equal(t, want, manager.Status().State)
			release()
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("cleanup did not join after release")
			}
			if terminal {
				require.Equal(t, "terminal", manager.Status().State)
				require.Equal(t, first.Error(), manager.Status().Reason)
			} else {
				require.Equal(t, "stopped", manager.Status().State)
			}
		})
	}
}
