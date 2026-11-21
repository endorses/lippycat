//go:build hunter || all

package connection

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func awaitDrainBarrier(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("connection drain did not reach the ownership barrier")
	}
}

func awaitAcceptedSetup(t *testing.T, m *Manager) {
	t.Helper()
	require.Eventually(t, func() bool {
		m.sourceMu.Lock()
		defer m.sourceMu.Unlock()
		return !m.sourceSetupActive
	}, 5*time.Second, time.Millisecond)
}

func TestBeginDrainSetupCommitAndFenceCannotReopen(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "fence_wins", true: "setup_wins"}[committed], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			m := &Manager{ctx: ctx, connCtx: ctx, connCancel: cancel}
			require.True(t, m.beginSourceSetup())
			source := m.sourceContext()
			if committed {
				m.finishSourceSetup()
			}
			// First-stop handling may run while these actual owner locks are
			// occupied. It must neither wait on them nor join accepted work.
			m.sourceMu.Lock()
			m.reconnectMu.Lock()
			m.packetOperationMu.Lock()
			done := make(chan struct{})
			go func() { m.BeginDrain(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				m.packetOperationMu.Unlock()
				m.reconnectMu.Unlock()
				m.sourceMu.Unlock()
				t.Fatal("BeginDrain waited for an owner lock")
			}
			m.packetOperationMu.Unlock()
			m.reconnectMu.Unlock()
			m.sourceMu.Unlock()
			if committed {
				require.NoError(t, source.Err())
				require.NoError(t, ctx.Err())
			} else {
				require.ErrorIs(t, source.Err(), context.Canceled)
				require.ErrorIs(t, ctx.Err(), context.Canceled)
				m.finishSourceSetup()
			}
			m.sourceWg.Wait()
			for range 3 {
				m.BeginDrain()
				require.False(t, m.beginSourceSetup())
				require.False(t, m.launchSourceWorker(func() { t.Error("new worker crossed drain fence") }))
				require.Same(t, fencedConnectionSetup, m.setupOwner.Load())
			}
		})
	}
}

func TestBeginDrainPreservesAcceptedPacketAndControlOwners(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	controls := make(chan *data.StreamControl, 8)
	m, peer := finitePassConnection(t, func(ctrl *data.StreamControl) { controls <- ctrl }, &allowed)
	awaitAcceptedSetup(t, m)
	source, pass, generation := m.sourceContext(), m.packetPassSnapshot(), m.generation.Load()
	registration, owner := m.registration, m.GetForwardingManager()
	m.BeginDrain()
	require.NoError(t, source.Err())
	require.NoError(t, pass.ctx.Err())
	require.NoError(t, m.connCtx.Err())
	require.Same(t, registration, m.registration)
	require.Same(t, owner, m.GetForwardingManager())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error {
		t.Error("settlement was admitted after drain")
		return nil
	}, func(context.Context) error { t.Error("capture rotation crossed drain"); return nil })
	require.ErrorIs(t, err, ErrConnectionDraining)
	require.ErrorIs(t, m.register(), ErrConnectionDraining)
	require.NoError(t, pass.ctx.Err(), "refused registration must not cancel accepted payload")
	_, err = owner.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1, 2, 3}})
	require.NoError(t, err)
	owner.SendBatch()
	select {
	case batch := <-peer.packetBatches:
		require.EqualValues(t, 1, batch.Sequence)
		require.Equal(t, []byte{1, 2, 3}, batch.Packets[0].Data)
	case <-ctx.Done():
		t.Fatal("accepted payload did not cross the preserved actual stream")
	}
	select {
	case ctrl := <-controls:
		require.EqualValues(t, 1, ctrl.AckSequence)
	case <-ctx.Done():
		t.Fatal("accepted control receiver did not deliver the response")
	}
	require.Equal(t, generation, m.generation.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	require.NoError(t, m.QuiesceSourceWorkers(ctx))
	require.ErrorIs(t, source.Err(), context.Canceled)
	require.NoError(t, m.connCtx.Err(), "final source join leaves original heartbeat available")
}

func TestBeginDrainRealDisconnectRetiresWithoutRetry(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "sealed"}[sealed], func(t *testing.T) {
			var allowed atomic.Bool
			allowed.Store(true)
			var options []func(*Config)
			if sealed {
				options = append(options, retirementRetryConfig)
			}
			m, peer := finitePassConnection(t, nil, &allowed, options...)
			awaitAcceptedSetup(t, m)
			pass, generation, route := m.packetPassSnapshot(), m.generation.Load(), m.connCtx
			m.BeginDrain()
			m.markPacketPassDisconnected(pass, generation-1)
			require.NoError(t, route.Err(), "stale failure cannot retire the accepted lane")
			m.markPacketPassDisconnected(pass, generation)
			awaitDrainBarrier(t, route.Done())
			m.Stop()
			require.Eventually(t, func() bool { return m.Status().State == "stopped" }, 5*time.Second, time.Millisecond)
			require.Equal(t, generation, m.generation.Load())
			require.EqualValues(t, 1, peer.registrations.Load())
			require.EqualValues(t, 1, peer.probes.Load(), "drain cannot replace even sealed payload transport")
		})
	}
}

func TestBeginDrainCancelsInFlightRegistration(t *testing.T) {
	peer := &candidateProcessor{stallRegistration: true, registrationReleased: make(chan struct{})}
	address := startCandidate(t, peer)
	cfg := failoverTestConfig(address)
	cfg.Failover.AttemptTimeout = time.Hour
	collector := stats.New()
	factory := &finitePassFactory{stats: collector, queue: make(chan *pipeline.PacketBatch, 4)}
	m := New(cfg, collector, &mockFilterManager{}, nil, factory, nil)
	var workers sync.WaitGroup
	m.Start(t.Context(), &workers)
	joined := make(chan struct{})
	go func() { workers.Wait(); close(joined) }()
	t.Cleanup(func() { m.Stop(); awaitDrainBarrier(t, joined) })
	require.Eventually(t, func() bool { return peer.registrations.Load() == 1 }, 5*time.Second, time.Millisecond)
	m.BeginDrain()
	awaitDrainBarrier(t, peer.registrationReleased)
	m.Stop()
	awaitDrainBarrier(t, joined)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.Zero(t, peer.probes.Load())
	require.False(t, m.hadReadyRegistration.Load())
}

type drainObservedContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *drainObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestBeginDrainFencesRegistrationAtActualAdmissionGate(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	observed := &drainObservedContext{Context: t.Context(), observed: make(chan struct{})}
	m.setupCtx = observed
	m.registrationAdmissionMu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			m.registrationAdmissionMu.Unlock()
		}
	})
	result := make(chan error, 1)
	go func() { result <- m.register() }()
	// The actual registration path has built its request and reached the
	// held admission gate, so its entry-only check has already passed.
	awaitDrainBarrier(t, observed.observed)
	drained := make(chan struct{})
	go func() { m.BeginDrain(); close(drained) }()
	awaitDrainBarrier(t, drained)
	m.registrationAdmissionMu.Unlock()
	locked = false
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrConnectionDraining)
	case <-time.After(5 * time.Second):
		t.Fatal("registration did not retire after the gate opened")
	}
	require.Nil(t, client.request, "no RPC may be admitted after the drain fence")
}

func TestBeginDrainPinsFinalHeartbeatToAcceptedLane(t *testing.T) {
	m, stream, _ := startControlledHeartbeat(t, false)
	var fault atomic.Bool
	m.config.HasTerminalFault = fault.Load
	m.BeginDrain()
	owner := m.finalStatus.Load()
	m.BeginDrain()
	require.Same(t, owner, m.finalStatus.Load())
	result := finalPublishResult(m, t.Context())
	report := receiveHeartbeat(t, stream)
	require.Equal(t, management.HunterStatus_STATUS_STOPPING, report.Status)
	acknowledgeHeartbeat(t, stream, report.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	require.NoError(t, m.connCtx.Err())
	fault.Store(true)
	result = finalPublishResult(m, t.Context())
	report = receiveHeartbeat(t, stream)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, report.Status)
	acknowledgeHeartbeat(t, stream, report.TimestampNs)
	require.NoError(t, awaitHeartbeatResult(t, result))
	m.generation.Add(1)
	require.ErrorIs(t, m.PublishFinalHeartbeat(t.Context()), ErrHeartbeatUnavailable)
}

type drainingEventStream struct {
	*eventAccessStream
	controls chan error
	accepted atomic.Bool
}

func (s *drainingEventStream) Recv() (*eventsv1.EventIngressControl, error) {
	if !s.accepted.Swap(true) {
		return s.eventAccessStream.Recv()
	}
	select {
	case err := <-s.controls:
		return nil, err
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func TestBeginDrainPreservesAuthenticatedEventRejection(t *testing.T) {
	m, client, _, stream := eventAccessFixture(t)
	current := &drainingEventStream{eventAccessStream: stream, controls: make(chan error, 1)}
	service := m.eventClient
	m.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
		_, err := service.StreamEvents(ctx)
		return current, err
	}}
	rejected := make(chan struct{})
	m.config.PrepareEventAccess = func(*eventforwarding.Client) (EventAccessAttempt, error) {
		return EventAccessAttempt{Rejected: func(reason destinationaccess.Reason) error {
			require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
			require.NoError(t, m.connCtx.Err(), "persist rejection before retiring the current lane")
			close(rejected)
			return nil
		}}, nil
	}
	require.NoError(t, m.startEventStreaming())
	require.NoError(t, m.eventSetupCommit())
	m.BeginDrain()
	require.NoError(t, m.connCtx.Err())
	require.Same(t, client, m.getEventForwarder())
	current.controls <- status.Error(codes.PermissionDenied, "revoked on authenticated accepted stream")
	awaitDrainBarrier(t, rejected)
	awaitDrainBarrier(t, m.connCtx.Done())
	m.sourceWg.Wait()
}

func TestBeginDrainCancelsAdmittedPayloadRetrySetup(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	var opens atomic.Uint32
	entered, canceled := make(chan struct{}), make(chan struct{})
	m, peer := finitePassConnection(t, nil, &allowed, func(c *Config) {
		retirementRetryConfig(c)
		c.PacketPassRetryTimeout = time.Hour
		c.OpenPacketStream = func(lifetime, setup context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
			if opens.Add(1) == 1 {
				return data.NewDataServiceClient(conn).StreamPackets(lifetime)
			}
			close(entered)
			<-setup.Done()
			close(canceled)
			return nil, setup.Err()
		}
	})
	awaitAcceptedSetup(t, m)
	generation := m.generation.Load()
	m.markPacketPassDisconnected(m.packetPassSnapshot(), generation)
	awaitDrainBarrier(t, entered)
	m.BeginDrain()
	awaitDrainBarrier(t, canceled)
	m.Stop()
	require.Eventually(t, func() bool { return m.Status().State == "stopped" }, 5*time.Second, time.Millisecond)
	require.Equal(t, generation, m.generation.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 1, peer.probes.Load())
	require.EqualValues(t, 2, opens.Load(), "only the already admitted retry may have opened")
	require.Same(t, fencedConnectionSetup, m.setupOwner.Load())
}
