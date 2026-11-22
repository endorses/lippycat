//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type retiringPacketStream struct {
	data.DataService_StreamPacketsClient
	retired  atomic.Uint32
	onRetire func()
}

func (s *retiringPacketStream) RetireAfterJoin() {
	s.retired.Add(1)
	if s.onRetire != nil {
		s.onRetire()
	}
}

type retiringBlockedStream struct {
	*transportBlockedStream
	recvEntered chan struct{}
	recvRelease chan struct{}
	recvActive  atomic.Bool
	recvOnce    sync.Once
	retired     atomic.Uint32
	overlapped  atomic.Bool
}

func (s *retiringBlockedStream) Recv() (*data.StreamControl, error) {
	s.recvActive.Store(true)
	defer s.recvActive.Store(false)
	s.recvOnce.Do(func() { close(s.recvEntered) })
	<-s.recvRelease
	return nil, context.Canceled
}

func (s *retiringBlockedStream) RetireAfterJoin() {
	if s.active.Load() || s.recvActive.Load() {
		s.overlapped.Store(true)
	}
	s.retired.Add(1)
}

func TestPacketStreamRetirementWaitsForActualSenderAndReceiverJoin(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &retiringBlockedStream{transportBlockedStream: &transportBlockedStream{started: make(chan struct{}), release: make(chan struct{})}, recvEntered: make(chan struct{}), recvRelease: make(chan struct{})}
	releaseSend := sync.OnceFunc(func() { close(s.release) })
	releaseRecv := sync.OnceFunc(func() { close(s.recvRelease) })
	t.Cleanup(releaseSend)
	t.Cleanup(releaseRecv)
	queue := make(chan *pipeline.PacketBatch, 1)
	fwd := forwarding.New(forwarding.Config{ExternalProducer: true, BatchSize: 1, SendTimeout: time.Hour}, &teardownStats{}, nil, ctx, queue)
	fwd.SetStream(s)
	unpublished := forwarding.New(forwarding.Config{BatchSize: 10, BatchTimeout: time.Hour}, &teardownStats{}, nil, ctx, make(chan *pipeline.PacketBatch, 1))
	unpublishedReleased := make(chan struct{})
	_, err := unpublished.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() { close(unpublishedReleased) }})
	require.NoError(t, err)
	pass := &packetPass{ctx: ctx, cancel: cancel, stream: s}
	m := &Manager{ctx: t.Context(), connCtx: ctx, connCancel: cancel, packetPass: pass, stream: s, forwardingManager: fwd, forwardingExitGrace: time.Millisecond}
	require.True(t, m.launchPacketWorker(m.handleStreamControl))
	queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}}}
	select {
	case <-s.started:
	case <-time.After(time.Second):
		t.Fatal("actual sender did not enter Send")
	}
	select {
	case <-s.recvEntered:
	case <-time.After(time.Second):
		t.Fatal("sole control receiver did not enter Recv")
	}
	forced := make(chan struct{})
	m.closeDataTransport = func() error { close(forced); return nil }
	done := make(chan struct{})
	go func() { m.cleanupWithForwarder(unpublished); close(done) }()
	<-forced
	require.Zero(t, s.retired.Load(), "cancellation/transport close is not either worker's join")
	releaseSend()
	fwd.Wait()
	require.EqualValues(t, 1, s.closed.Load(), "sender has half-closed its stream")
	require.Zero(t, s.retired.Load(), "CloseSend must retain receipt-validation ownership while Recv is alive")
	select {
	case <-unpublishedReleased:
		t.Fatal("unpublished owner closed before control join")
	default:
	}
	releaseRecv()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup failed to join the actual receiver")
	}
	require.EqualValues(t, 1, s.retired.Load())
	require.False(t, s.overlapped.Load())
	select {
	case <-unpublishedReleased:
	default:
		t.Fatal("distinct unpublished owner was not closed")
	}
	m.retirePacketPass(pass)
	m.cleanup()
	require.EqualValues(t, 1, s.retired.Load(), "repeat cleanup is passive")
}

type refusedFactoryStream struct {
	data.DataService_StreamPacketsClient
	entered, release    chan struct{}
	once                sync.Once
	active              atomic.Bool
	retired             atomic.Uint32
	retiredWhileSending atomic.Bool
	storeAvailable      atomic.Bool
	spool               *packetspool.Spool
	identity            packetspool.Identity
}

func (s *refusedFactoryStream) Send(batch *data.PacketBatch) error {
	if len(batch.Packets) == 0 {
		return s.DataService_StreamPacketsClient.Send(batch)
	}
	s.active.Store(true)
	defer s.active.Store(false)
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return errors.New("refused factory transport canceled")
}
func (s *refusedFactoryStream) RetireAfterJoin() {
	if s.active.Load() {
		s.retiredWhileSending.Store(true)
	}
	s.storeAvailable.Store(s.spool.CheckIdentity(s.identity) == nil && s.spool.Status().PendingRecords == 1)
	s.retired.Add(1)
}

func TestPacketStreamCheckedFactoryErrorJoinsUnpublishedSenderBeforeRetirement(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "receiver", AckScope: packetspool.Receiver, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{{Data: []byte("retained")}}})
	require.NoError(t, err)
	var manager *Manager
	releaseReentered := make(chan error, 1)
	want := errors.New("checked factory returned an owned sender and error")
	stream := &refusedFactoryStream{entered: make(chan struct{}), release: make(chan struct{}), spool: spool, identity: spool.Identity()}
	unblock := sync.OnceFunc(func() { close(stream.release) })
	defer unblock()
	factory := &checkedRouteFactory{create: func(ctx context.Context, opened data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
		queue := make(chan *pipeline.PacketBatch, 1)
		owner := forwarding.New(forwarding.Config{ExternalProducer: true, BatchSize: 10, BatchTimeout: time.Hour, SendTimeout: time.Hour}, &teardownStats{}, nil, ctx, queue)
		owner.SetStream(opened)
		_, addErr := owner.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() {
			manager.packetOperationMu.Lock()
			manager.packetOperationMu.Unlock()
			_, releaseErr := manager.WithForwardingManager(func(_ context.Context, current *forwarding.Manager) error {
				if current != nil {
					return errors.New("refused callback reached a published owner")
				}
				return nil
			})
			releaseReentered <- releaseErr
		}})
		if addErr != nil {
			return owner, addErr
		}
		queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}}}
		<-stream.entered
		return owner, want
	}}
	peer := &candidateProcessor{packetBatches: make(chan *data.PacketBatch, 1)}
	cfg := failoverTestConfig(startCandidate(t, peer))
	cfg.MaxReconnectAttempts = 1
	cfg.OpenPacketStream = func(lifetime, _ context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		opened, err := data.NewDataServiceClient(conn).StreamPackets(lifetime)
		if err != nil {
			return nil, err
		}
		stream.DataService_StreamPacketsClient = opened
		return stream, nil
	}
	m := New(cfg, &mockStatsCollector{}, &mockFilterManager{}, nil, factory, nil)
	manager = m
	m.forwardingExitGrace = time.Millisecond
	forceEntered := make(chan struct{})
	m.closeDataTransport = func() error { close(forceEntered); return nil }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var workers sync.WaitGroup
	m.Start(ctx, &workers)
	joined := make(chan struct{})
	go func() { workers.Wait(); close(joined) }()
	t.Cleanup(func() { cancel(); unblock(); <-joined })
	select {
	case <-forceEntered:
	case <-time.After(time.Second):
		t.Fatal("failed owner did not reach transport-close join")
	}
	require.Nil(t, m.GetForwardingManager(), "error result cannot become the published route")
	require.Zero(t, stream.retired.Load(), "unpublished sender still owns Send")
	require.NoError(t, spool.CheckIdentity(stream.identity))
	unblock()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("refused sender did not join")
	}
	require.EqualValues(t, 1, stream.retired.Load())
	require.False(t, stream.retiredWhileSending.Load())
	require.True(t, stream.storeAvailable.Load(), "stream retirement must precede persistent resource close")
	require.Contains(t, m.Status().Reason, want.Error(), "cleanup must retain the original factory failure")
	select {
	case releaseErr := <-releaseReentered:
		require.NoError(t, releaseErr)
	default:
		t.Fatal("unpublished Close lost its admission-reentrant cleanup boundary")
	}
	require.Empty(t, m.modeReady)
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().AckedSequence)
}

func TestPacketStreamFiniteReplacementRetiresOnlyJoinedExactPass(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var once sync.Once
	var streamsMu sync.Mutex
	var streams []*retiringPacketStream
	m, _ := finitePassConnection(t, func(*data.StreamControl) { once.Do(func() { close(entered); <-release }) }, &allowed, func(c *Config) {
		c.OpenPacketStream = func(lifetime, _ context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
			stream, err := data.NewDataServiceClient(conn).StreamPackets(lifetime)
			if err != nil {
				return nil, err
			}
			owner := &retiringPacketStream{DataService_StreamPacketsClient: stream}
			streamsMu.Lock()
			streams = append(streams, owner)
			streamsMu.Unlock()
			return owner, nil
		}
	})
	oldPass := m.packetPassSnapshot()
	oldStream := oldPass.stream.(*retiringPacketStream)
	old := m.GetForwardingManager()
	_, err := old.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1}})
	require.NoError(t, err)
	old.SendBatch()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("actual receiver callback not entered")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	settling := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := m.ReplacePacketPass(ctx, func(context.Context, *forwarding.Manager) error { close(settling); return nil }, func(context.Context) error {
			if oldStream.retired.Load() != 1 {
				return errors.New("rotation overtook exact old stream retirement")
			}
			return nil
		})
		done <- err
	}()
	<-settling
	require.Zero(t, oldStream.retired.Load())
	unblock()
	require.NoError(t, <-done)
	newPass := m.packetPassSnapshot()
	require.NotSame(t, oldPass, newPass)
	newStream := newPass.stream.(*retiringPacketStream)
	require.EqualValues(t, 1, oldStream.retired.Load())
	require.Zero(t, newStream.retired.Load())
	m.retirePacketPass(oldPass)
	require.EqualValues(t, 1, oldStream.retired.Load())
	require.Zero(t, newStream.retired.Load(), "a delayed old retirement cannot touch its successor")
	m.Stop()
	require.Eventually(t, func() bool { return newStream.retired.Load() == 1 }, time.Second, time.Millisecond)
	streamsMu.Lock()
	require.Len(t, streams, 2)
	streamsMu.Unlock()
}

func TestPacketStreamFailedSetupRetiresOwnedStreamWithoutSender(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	s := &retiringPacketStream{DataService_StreamPacketsClient: &transportBlockedStream{}}
	m := &Manager{ctx: ctx, connCtx: ctx, connCancel: cancel}
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return s, nil
	}
	failure := errors.New("readiness authorization refused")
	m.config.PreparePacketAccess = func(data.DataService_StreamPacketsClient) (PacketAccessAttempt, error) {
		return PacketAccessAttempt{}, failure
	}
	require.ErrorIs(t, m.startStreaming(), failure)
	pass := m.packetPassSnapshot()
	require.Zero(t, s.retired.Load())
	require.NoError(t, m.closeFailedPacketPass(nil))
	require.EqualValues(t, 1, s.retired.Load())
	m.retirePacketPass(pass)
	m.cleanup()
	require.EqualValues(t, 1, s.retired.Load())
}

func TestPacketStreamCleanupJoinsLateSetupPublicationBeforeRetirement(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &retiringPacketStream{DataService_StreamPacketsClient: &widthProbeStream{control: &data.StreamControl{}}}
	m := &Manager{ctx: t.Context(), connCtx: ctx, connCancel: cancel}
	m.config.OpenPacketStream = func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
		return s, nil
	}
	publish := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(publish) })
	t.Cleanup(unblock)
	setupResult := make(chan error, 1)
	// Model an already-admitted setup callback which reaches its publication
	// boundary late. The setup call itself, not its cancellation, owns its join.
	require.True(t, m.launchSourceWorker(func() {
		<-publish
		setupResult <- m.startStreamingOnConnection(context.Background(), nil)
	}))
	done := make(chan struct{})
	go func() { m.cleanup(); close(done) }()
	require.Eventually(t, func() bool { return heartbeatRetirementStack("(*Manager).cleanup", "sync.(*WaitGroup).Wait") }, time.Second, time.Millisecond)
	require.Zero(t, s.retired.Load())
	unblock()
	require.NoError(t, <-setupResult)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("late setup owner did not join")
	}
	require.EqualValues(t, 1, s.retired.Load(), "cleanup must capture the completed setup owner, not an earlier nil pass")
	require.Nil(t, m.packetPassSnapshot())
}

func TestPacketStreamTimedOutReplacementDoesNotRetireUnjoinedReceiver(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var once sync.Once
	m, _ := finitePassConnection(t, func(*data.StreamControl) { once.Do(func() { close(entered); <-release }) }, &allowed, func(c *Config) {
		c.OpenPacketStream = func(lifetime, _ context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
			stream, err := data.NewDataServiceClient(conn).StreamPackets(lifetime)
			if err != nil {
				return nil, err
			}
			return &retiringPacketStream{DataService_StreamPacketsClient: stream}, nil
		}
	})
	pass := m.packetPassSnapshot()
	owner := pass.stream.(*retiringPacketStream)
	old := m.GetForwardingManager()
	_, err := old.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte{1}})
	require.NoError(t, err)
	old.SendBatch()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("actual receiver callback not entered")
	}
	ctx, cancel := context.WithCancel(t.Context())
	bounded, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := m.ReplacePacketPass(bounded, func(context.Context, *forwarding.Manager) error { return nil }, func(context.Context) error { return errors.New("canceled replacement rotated") })
		done <- err
	}()
	select {
	case <-pass.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("replacement did not reach actual old-pass join")
	}
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.Zero(t, owner.retired.Load(), "canceled operation is not proof of sender/control join")
	m.Stop()
	require.Zero(t, owner.retired.Load(), "even terminal cleanup retains ownership while the receiver is blocked")
	unblock()
	require.Eventually(t, func() bool { return owner.retired.Load() == 1 }, time.Second, time.Millisecond)
}
