//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"google.golang.org/grpc"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func finalPublishResult(m *Manager, ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() { result <- m.PublishFinalHeartbeat(ctx) }()
	return result
}

func TestFinalHeartbeatSurvivesFrozenSourceCompletionButNotHeartbeatFailure(t *testing.T) {
	m, stream, _ := startControlledHeartbeat(t, false)
	require.True(t, m.beginSourceSetup())
	ctx := m.sourceContext()
	exited := make(chan struct{})
	require.True(t, m.launchSourceWorker(func() { <-ctx.Done(); m.MarkDisconnected(); close(exited) }))
	m.finishSourceSetup()
	m.config.HasTerminalFault = func() bool { return true }
	m.FreezeForFinalStatus()
	require.NoError(t, m.QuiesceSourceWorkers(context.Background()))
	<-exited
	require.NoError(t, m.connCtx.Err(), "local completion must preserve original management lane")
	require.False(t, m.launchSourceWorker(func() { t.Error("post-quiesce source launch") }))
	result := finalPublishResult(m, context.Background())
	report := receiveHeartbeat(t, stream)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, report.Status)
	acknowledgeHeartbeat(t, stream, report.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	result = finalPublishResult(m, context.Background())
	receiveHeartbeat(t, stream)
	failure := errors.New("original heartbeat transport failed")
	stream.replies <- heartbeatReply{err: failure}
	require.ErrorIs(t, awaitHeartbeatResult(t, result), failure)
	require.ErrorIs(t, m.connCtx.Err(), context.Canceled, "freeze must not hide actual heartbeat failure")
	require.Error(t, m.PublishFinalHeartbeat(context.Background()))
}

func TestFinalHeartbeatNeverWaitsForReadinessOrUsesSuccessor(t *testing.T) {
	for _, scenario := range []string{"unstarted", "preready", "successor"} {
		t.Run(scenario, func(t *testing.T) {
			m := &Manager{}
			if scenario == "successor" {
				var stream *controlledHeartbeatStream
				m, stream, _ = startControlledHeartbeat(t, false)
				m.FreezeForFinalStatus()
				m.generation.Store(2)
				require.ErrorIs(t, m.PublishFinalHeartbeat(context.Background()), ErrHeartbeatUnavailable)
				select {
				case <-stream.reports:
					t.Fatal("frozen request reached another generation")
				default:
				}
				return
			}
			if scenario == "preready" {
				m.generation.Store(1)
			}
			m.FreezeForFinalStatus()
			// Installation after the boundary cannot turn missing readiness into success.
			lane := &heartbeatLane{generation: m.generation.Load(), requests: make(chan *heartbeatRequest), done: make(chan struct{})}
			m.installHeartbeatLane(lane)
			result := finalPublishResult(m, context.Background())
			require.ErrorIs(t, awaitHeartbeatResult(t, result), ErrHeartbeatUnavailable)
		})
	}
}

func TestFinalHeartbeatCancellationJoinsOriginalLane(t *testing.T) {
	m, stream, _ := startControlledHeartbeat(t, true)
	m.FreezeForFinalStatus()
	ctx, cancel := context.WithCancel(context.Background())
	result := finalPublishResult(m, ctx)
	receiveHeartbeat(t, stream)
	cancel()
	require.ErrorIs(t, awaitHeartbeatResult(t, result), context.Canceled)
	require.Zero(t, stream.sends.Load())
	select {
	case <-stream.receiverExited:
	default:
		t.Fatal("receiver still owns original lane")
	}
}

func TestQuiesceSourceWorkersTimeoutDoesNotClaimJoinAndClosesLaunchGate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := &Manager{connCtx: ctx}
	require.True(t, m.beginSourceSetup())
	source := m.sourceContext()
	entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	require.True(t, m.launchSourceWorker(func() { close(entered); <-source.Done(); <-release; close(joined) }))
	<-entered
	m.finishSourceSetup()
	m.FreezeForFinalStatus()
	deadline, stop := context.WithCancel(context.Background())
	stop()
	require.ErrorIs(t, m.QuiesceSourceWorkers(deadline), context.Canceled)
	select {
	case <-joined:
		t.Fatal("held owner falsely joined")
	default:
	}
	require.False(t, m.beginSourceSetup())
	require.False(t, m.launchSourceWorker(func() { t.Error("admitted after final barrier") }))
	close(release)
	require.NoError(t, m.QuiesceSourceWorkers(context.Background()))
	<-joined
}

func TestSourceQuiescencePreservesRealManagementLaneAndJoinsBeforeControlExit(t *testing.T) {
	primary, backup := &candidateProcessor{}, &candidateProcessor{}
	address, backupAddress := startCandidate(t, primary), startCandidate(t, backup)
	control, cancelControl := context.WithCancel(context.Background())
	source, cancelSource := context.WithCancel(context.Background())
	buffer, err := capture.NewPacketBufferWithConfig(source, capture.PacketBufferConfig{RegularCapacity: 2, SIPCapacity: 2, OutputCapacity: 2})
	require.NoError(t, err)
	provider := &mockCaptureManager{buffer: buffer}
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	cfg := failoverTestConfig(address, backupAddress)
	cfg.OpenMediaRules = func(lifetime, _ context.Context, _ grpc.ClientConnInterface) (func() error, error) {
		return func() error { close(entered); <-lifetime.Done(); close(canceled); <-release; return nil }, nil
	}
	m := New(cfg, &mockStatsCollector{}, &mockFilterManager{}, provider, &liveForwardingFactory{capture: provider}, nil)
	var wg sync.WaitGroup
	m.StartWithSourceContext(control, source, &wg)
	stopped := make(chan struct{})
	go func() { wg.Wait(); close(stopped) }()
	t.Cleanup(func() { releaseOnce(); cancelSource(); cancelControl(); <-stopped; buffer.Close() })
	awaitActive(t, m, address)
	<-entered
	require.Eventually(t, func() bool { return m.activeHeartbeat.Load() != nil }, 3*time.Second, time.Millisecond)
	m.FreezeForFinalStatus()
	cancelSource()
	<-canceled
	expired, stop := context.WithCancel(context.Background())
	stop()
	require.ErrorIs(t, m.QuiesceSourceWorkers(expired), context.Canceled)
	// Even before the held source joins, no source completion may retire control.
	m.MarkDisconnected()
	require.NoError(t, m.connCtx.Err())
	releaseOnce()
	require.NoError(t, m.QuiesceSourceWorkers(context.Background()))
	require.NoError(t, m.PublishFinalHeartbeat(context.Background()))
	require.EqualValues(t, 1, primary.registrations.Load())
	require.Zero(t, backup.registrations.Load())
	cancelControl()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("control did not join")
	}
	select {
	case <-m.sourceJoined:
	default:
		t.Fatal("control returned with source join helper alive")
	}
}

func TestFrozenManagerDoesNotStartAnEndpoint(t *testing.T) {
	control, cancel := context.WithCancel(context.Background())
	defer cancel()
	var entered atomic.Bool
	cfg := failoverTestConfig("127.0.0.1:1")
	cfg.OnEndpoint = func(context.Context, failover.Endpoint) error {
		entered.Store(true)
		return errors.New("unexpected setup")
	}
	m := New(cfg, nil, nil, nil, nil, nil)
	m.FreezeForFinalStatus()
	var wg sync.WaitGroup
	m.StartWithSourceContext(control, context.Background(), &wg)
	require.NoError(t, m.QuiesceSourceWorkers(context.Background()))
	require.ErrorIs(t, m.PublishFinalHeartbeat(context.Background()), ErrHeartbeatUnavailable)
	cancel()
	wg.Wait()
	require.False(t, entered.Load())
}
