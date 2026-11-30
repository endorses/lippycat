//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type replayEOFPeer struct {
	replayAdmissionPeer
	resume               chan struct{}
	batches              chan *data.PacketBatch
	eof                  chan string
	aborted              chan error
	finalized            chan struct{}
	result               error
	disconnectAfterBatch bool
	ackBeforeDisconnect  bool
	busyFirstRetry       bool
	retryReady           chan struct{}
	streams              atomic.Uint32
}

func (p *replayEOFPeer) StreamPackets(stream data.DataService_StreamPacketsServer) error {
	probe, err := stream.Recv()
	if err != nil {
		return err
	}
	p.opened <- probe
	ordinal := p.streams.Add(1)
	if ordinal == 2 && p.busyFirstRetry {
		return status.Error(codes.Aborted, "previous replay receiver still attached")
	}
	if ordinal == 3 && p.retryReady != nil {
		select {
		case <-p.retryReady:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
	if err := stream.Send(&data.StreamControl{RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: p.readinessVersion, FlowControl: data.FlowControl_FLOW_PAUSE}); err != nil {
		return err
	}
	select {
	case <-p.resume:
	case <-stream.Context().Done():
		p.aborted <- stream.Context().Err()
		return stream.Context().Err()
	}
	if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}); err != nil {
		return err
	}
	for {
		batch, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			p.eof <- probe.CaptureEpoch
			select {
			case <-p.finalized:
				return p.result
			case <-stream.Context().Done():
				p.aborted <- stream.Context().Err()
				return stream.Context().Err()
			}
		}
		if err != nil {
			p.aborted <- err
			return err
		}
		p.batches <- batch
		if p.disconnectAfterBatch {
			if p.ackBeforeDisconnect {
				if err := stream.Send(&data.StreamControl{AckSequence: batch.Sequence}); err != nil {
					return err
				}
			}
			return status.Error(codes.Unavailable, "interrupted replay payload stream")
		}
	}
}

func testReplayEOFConnection(t *testing.T, terminal error, allowed func() bool, configure ...func(*replayEOFPeer)) (*Manager, *replayEOFPeer, *forwarding.FiniteReplayQueue, *atomic.Pointer[packetwire.BestEffortReplayIdentity]) {
	t.Helper()
	peer := &replayEOFPeer{
		replayAdmissionPeer: replayAdmissionPeer{registrationVersion: 1, readinessVersion: 1, opened: make(chan *data.PacketBatch, 4)},
		resume:              make(chan struct{}), batches: make(chan *data.PacketBatch, 4), eof: make(chan string, 4),
		aborted: make(chan error, 4), finalized: make(chan struct{}), result: terminal,
	}
	for _, apply := range configure {
		apply(peer)
	}
	cfg := failoverTestConfig("processor:55555")
	cfg.PacketPassRetryTimeout = time.Second
	var identity atomic.Pointer[packetwire.BestEffortReplayIdentity]
	identity.Store(&packetwire.BestEffortReplayIdentity{ProducerSessionID: "finite-test", CaptureEpoch: "first-pass"})
	cfg.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) { return *identity.Load(), nil }
	packet, _ := bestEffortReplayTestPacket(t)
	batch, err := grpcadapter.FromPacketBatchWithOfflineProvenance(&data.PacketBatch{HunterId: cfg.HunterID, Sequence: 1, Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	memory := make(chan *pipeline.PacketBatch, 1)
	memory <- batch
	queue := forwarding.NewFiniteReplayQueue(memory)
	counters := stats.New()
	factory := &checkedRouteFactory{create: func(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
		owner, err := forwarding.NewChecked(forwarding.Config{ExternalProducer: true, DeferAdmission: true, FiniteReplayQueue: queue, SendAllowed: allowed}, counters, nil, ctx, memory)
		if err == nil {
			owner.SetStream(stream)
		}
		return owner, err
	}}
	m := New(cfg, counters, &mockFilterManager{}, nil, factory, nil)
	m.dialClient = backlogPeerDialer(t, peer)
	runPacketReadyManager(t, m)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err = m.WaitAcceptedMode(ctx)
	require.NoError(t, err)
	require.True(t, m.GetForwardingManager().IsPaused())
	require.Equal(t, "first-pass", receiveReplayEOFTest(t, ctx, peer.opened).CaptureEpoch)
	return m, peer, queue, &identity
}

func receiveReplayEOFTest[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatal("replay EOF test did not reach the expected boundary", ctx.Err())
		var zero T
		return zero
	}
}

func TestBestEffortReplayEOFFinishesBeforeSameRegistrationRotation(t *testing.T) {
	m, peer, queue, identity := testReplayEOFConnection(t, nil, nil)
	old, pass := m.GetForwardingManager(), m.packetPassSnapshot()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	settling := make(chan struct{})
	rotated := make(chan struct{})
	go func() {
		_, err := m.ReplacePacketPass(ctx, func(settleCtx context.Context, current *forwarding.Manager) error {
			close(settling)
			if current != old {
				return errors.New("settlement changed the current replay owner")
			}
			if err := current.FinishReplayDelivery(settleCtx); err != nil {
				return err
			}
			canceled, stop := context.WithCancel(settleCtx)
			stop()
			if err := current.FinishReplayDelivery(canceled); !errors.Is(err, context.Canceled) {
				return errors.New("settled replay did not honor caller cancellation")
			}
			return current.FinishReplayDelivery(settleCtx)
		}, func(context.Context) error {
			identity.Store(&packetwire.BestEffortReplayIdentity{ProducerSessionID: "finite-test", CaptureEpoch: "second-pass"})
			close(rotated)
			return nil
		})
		finished <- err
	}()
	receiveReplayEOFTest(t, ctx, settling)
	close(peer.resume)
	batch := receiveReplayEOFTest(t, ctx, peer.batches)
	require.EqualValues(t, 1, batch.Sequence)
	require.Equal(t, "first-pass", batch.CaptureEpoch)
	require.Equal(t, "first-pass", receiveReplayEOFTest(t, ctx, peer.eof))
	select {
	case <-rotated:
		t.Fatal("replay rotated before the peer joined EOF")
	case err := <-finished:
		t.Fatalf("replay finished before the peer joined EOF: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(peer.finalized)
	require.NoError(t, receiveReplayEOFTest(t, ctx, finished))
	require.Equal(t, "second-pass", receiveReplayEOFTest(t, ctx, peer.opened).CaptureEpoch)
	require.False(t, m.currentPacketPass(pass))
	require.NotSame(t, old, m.GetForwardingManager())
	require.ErrorIs(t, old.FinishReplayDelivery(ctx), forwarding.ErrDeliveryIncomplete)
	require.EqualValues(t, 1, peer.registrations.Load())
	require.False(t, queue.Incomplete())
}

func TestBestEffortReplayEOFRequiresSuccessfulReceiverJoin(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "receiver failure"
		if canceled {
			name = "canceled confirmation"
		}
		t.Run(name, func(t *testing.T) {
			m, peer, queue, _ := testReplayEOFConnection(t, status.Error(codes.DataLoss, "processor could not join output"), nil)
			owner := m.GetForwardingManager()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			finishCtx, cancelFinish := context.WithCancel(ctx)
			defer cancelFinish()
			finished := make(chan error, 1)
			go func() { finished <- owner.FinishReplayDelivery(finishCtx) }()
			close(peer.resume)
			receiveReplayEOFTest(t, ctx, peer.batches)
			receiveReplayEOFTest(t, ctx, peer.eof)
			if canceled {
				cancelFinish()
				require.ErrorIs(t, receiveReplayEOFTest(t, ctx, finished), context.Canceled)
				require.ErrorIs(t, receiveReplayEOFTest(t, ctx, peer.aborted), context.Canceled)
			} else {
				close(peer.finalized)
				require.ErrorIs(t, receiveReplayEOFTest(t, ctx, finished), forwarding.ErrDeliveryIncomplete)
			}
			owner.Wait()
			require.True(t, queue.Incomplete())
		})
	}
}

func TestBestEffortReplaySenderRetirementAbortsInsteadOfFinishingEOF(t *testing.T) {
	m, peer, queue, _ := testReplayEOFConnection(t, nil, func() bool { return false })
	owner := m.GetForwardingManager()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	close(peer.resume)
	// The sender fences the only batch before SendAllowed. Because it is
	// retiring, its deferred transport close must abort instead of confirming an empty pass.
	require.Equal(t, codes.Canceled, status.Code(receiveReplayEOFTest(t, ctx, peer.aborted)))
	require.Empty(t, peer.eof)
	require.Empty(t, peer.batches)
	require.True(t, queue.Incomplete())
	require.ErrorIs(t, owner.FinishReplayDelivery(ctx), forwarding.ErrDeliveryIncomplete)
}

func TestBestEffortReplayDisconnectPreservesEarlierHandoffUncertainty(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		name := "unacknowledged"
		if acknowledged {
			name = "acknowledged"
		}
		t.Run(name, func(t *testing.T) {
			m, peer, queue, identity := testReplayEOFConnection(t, nil, nil, func(p *replayEOFPeer) {
				p.disconnectAfterBatch = true
				p.ackBeforeDisconnect = acknowledged
				p.busyFirstRetry = true
				p.retryReady = make(chan struct{})
			})
			old, oldPass := m.GetForwardingManager(), m.packetPassSnapshot()
			generation := m.generation.Load()
			originalRegistration := m.registration
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			identity.Store(&packetwire.BestEffortReplayIdentity{ProducerSessionID: "unpublished", CaptureEpoch: "must-not-be-adopted"})
			close(peer.resume)
			require.EqualValues(t, 1, receiveReplayEOFTest(t, ctx, peer.batches).Sequence)
			if !acknowledged {
				require.Eventually(t, func() bool { return m.Status().State == "terminal" }, time.Second, time.Millisecond)
				require.True(t, queue.Incomplete())
				require.ErrorIs(t, m.FinishBestEffortReplayDelivery(ctx), forwarding.ErrDeliveryIncomplete)
				require.Empty(t, peer.opened)
				require.Empty(t, peer.eof)
				require.EqualValues(t, 1, peer.registrations.Load())
				return
			}
			for range 2 {
				probe := receiveReplayEOFTest(t, ctx, peer.opened)
				require.Equal(t, "first-pass", probe.CaptureEpoch)
				require.Equal(t, "finite-test", probe.ProducerSessionId)
			}
			short, stopShort := context.WithTimeout(ctx, 20*time.Millisecond)
			require.ErrorIs(t, m.FinishBestEffortReplayDelivery(short), context.DeadlineExceeded)
			stopShort()
			finished := make(chan error, 1)
			go func() { finished <- m.FinishBestEffortReplayDelivery(ctx) }()
			close(peer.retryReady)
			close(peer.finalized)
			require.NoError(t, receiveReplayEOFTest(t, ctx, finished))
			require.False(t, queue.Incomplete())
			require.Equal(t, "first-pass", receiveReplayEOFTest(t, ctx, peer.eof))
			require.False(t, m.currentPacketPass(oldPass))
			resumed, resumedPass := m.GetForwardingManager(), m.packetPassSnapshot()
			require.NotSame(t, old, resumed)
			rotated, err := m.ReplacePacketPass(ctx, func(ctx context.Context, sender *forwarding.Manager) error {
				if sender != resumed {
					return errors.New("settlement selected a stale replay sender")
				}
				return m.FinishBestEffortReplayDelivery(ctx)
			}, func(context.Context) error {
				identity.Store(&packetwire.BestEffortReplayIdentity{ProducerSessionID: "next-producer", CaptureEpoch: "second-pass"})
				return nil
			})
			require.NoError(t, err)
			require.NotSame(t, resumed, rotated)
			require.False(t, m.currentPacketPass(resumedPass))
			probe := receiveReplayEOFTest(t, ctx, peer.opened)
			require.Equal(t, "second-pass", probe.CaptureEpoch)
			require.Equal(t, "next-producer", probe.ProducerSessionId)
			require.NoError(t, m.FinishBestEffortReplayDelivery(ctx))
			require.Equal(t, "second-pass", receiveReplayEOFTest(t, ctx, peer.eof))
			require.Empty(t, peer.batches, "retired payload was replayed")
			require.Equal(t, generation, m.generation.Load())
			require.Same(t, originalRegistration, m.registration)
			require.EqualValues(t, 1, peer.registrations.Load())
		})
	}
}

func TestBestEffortReplayControlLossCannotRenewRegistration(t *testing.T) {
	m, peer, _, _ := testReplayEOFConnection(t, nil, nil)
	generation := m.generation.Load()
	m.markGenerationDisconnected(generation - 1)
	require.Equal(t, "connected", m.Status().State)
	m.markGenerationDisconnected(generation)
	require.Eventually(t, func() bool { return m.Status().State == "terminal" }, time.Second, time.Millisecond)
	require.Contains(t, m.Status().Reason, "authenticated registration lost")
	require.EqualValues(t, 1, peer.registrations.Load())
	require.Empty(t, peer.opened)
}

type replayPreflightPeer struct {
	data.DataService_StreamPacketsClient
	recvErr    error
	ack        uint64
	batches    chan *data.PacketBatch
	halfCloses atomic.Uint32
}

func (p *replayPreflightPeer) Recv() (*data.StreamControl, error) {
	if p.recvErr != nil {
		return nil, p.recvErr
	}
	return &data.StreamControl{AckSequence: p.ack}, nil
}

func (p *replayPreflightPeer) Send(batch *data.PacketBatch) error {
	p.batches <- batch
	return nil
}

func (p *replayPreflightPeer) CloseSend() error {
	p.halfCloses.Add(1)
	return nil
}

func TestBestEffortReplayPreflightTransportRetirement(t *testing.T) {
	for _, withPendingBatch := range []bool{false, true} {
		name := "EOF"
		if withPendingBatch {
			name = "packet batch"
		}
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			memory := make(chan *pipeline.PacketBatch, 1)
			queue := forwarding.NewFiniteReplayQueue(memory)
			if withPendingBatch {
				packet, _ := bestEffortReplayTestPacket(t)
				batch, err := grpcadapter.FromPacketBatchWithOfflineProvenance(&data.PacketBatch{HunterId: "edge", Sequence: 1, Packets: []*data.CapturedPacket{packet}})
				require.NoError(t, err)
				memory <- batch
			}
			counters := stats.New()
			newSender := func(peer *replayPreflightPeer) (*forwarding.Manager, *bestEffortReplayStream) {
				rpcCtx, abort := context.WithCancel(ctx)
				stream := &bestEffortReplayStream{
					PacketStream: learnedwire.NewPacketStream(peer, nil, packetwire.FullLinkTypeBits, packetwire.OriginalPacketViewProfile),
					hunterID:     "edge", identity: packetwire.BestEffortReplayIdentity{ProducerSessionID: "producer", CaptureEpoch: "pass"},
					rpcCtx: rpcCtx, abort: abort, recvDone: make(chan struct{}),
				}
				owner, err := forwarding.NewChecked(forwarding.Config{ExternalProducer: true, DeferAdmission: true, FiniteReplayQueue: queue}, counters, nil, ctx, memory)
				require.NoError(t, err)
				owner.SetStream(stream)
				t.Cleanup(func() { require.NoError(t, owner.Close()) })
				return owner, stream
			}
			peer := &replayPreflightPeer{recvErr: status.Error(codes.Unavailable, "stream ended before handoff"), batches: make(chan *data.PacketBatch, 1)}
			old, stream := newSender(peer)
			// Record the receive failure before its connection worker can cancel
			// the packet pass. The forwarder's own lifetime stays active here.
			_, err := stream.Recv()
			require.Equal(t, codes.Unavailable, status.Code(err))
			old.ReleaseAdmission()
			if !withPendingBatch {
				err := old.FinishReplayDelivery(ctx)
				require.ErrorIs(t, err, forwarding.ErrReplayTransportRetired)
			}
			old.Wait()
			require.NoError(t, old.ReplayDeliveryError())
			require.NoError(t, stream.replayRetryError())
			require.Empty(t, peer.batches)
			require.Zero(t, peer.halfCloses.Load())
			if withPendingBatch {
				successor := &replayPreflightPeer{ack: 1, batches: make(chan *data.PacketBatch, 1)}
				next, nextStream := newSender(successor)
				next.ReleaseAdmission()
				batch := receiveReplayEOFTest(t, ctx, successor.batches)
				require.EqualValues(t, 1, batch.Sequence)
				require.NotNil(t, batch.Packets[0].OfflineProvenance)
				_, err := nextStream.Recv()
				require.NoError(t, err)
				require.NoError(t, next.WaitDelivery(ctx))
			}
		})
	}
}

type replaySendAckPeer struct {
	data.DataService_StreamPacketsClient
	entered chan *data.PacketBatch
	release chan struct{}
}

func (p *replaySendAckPeer) Send(batch *data.PacketBatch) error {
	p.entered <- batch
	<-p.release
	return nil
}

func (*replaySendAckPeer) Recv() (*data.StreamControl, error) {
	return &data.StreamControl{AckSequence: 7}, nil
}

func TestBestEffortReplayAcceptsAcknowledgementWhileSendIsInFlight(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	peer := &replaySendAckPeer{entered: make(chan *data.PacketBatch, 1), release: make(chan struct{})}
	rpcCtx, abort := context.WithCancel(ctx)
	defer abort()
	stream := &bestEffortReplayStream{
		PacketStream: learnedwire.NewPacketStream(peer, nil, packetwire.FullLinkTypeBits, packetwire.OriginalPacketViewProfile),
		hunterID:     "edge", identity: packetwire.BestEffortReplayIdentity{ProducerSessionID: "producer", CaptureEpoch: "pass"},
		rpcCtx: rpcCtx, abort: abort, recvDone: make(chan struct{}),
	}
	packet, _ := bestEffortReplayTestPacket(t)
	sent := make(chan error, 1)
	go func() {
		sent <- stream.Send(&data.PacketBatch{HunterId: "edge", Sequence: 7, Packets: []*data.CapturedPacket{packet}})
	}()
	require.EqualValues(t, 7, receiveReplayEOFTest(t, ctx, peer.entered).Sequence)
	ack, err := stream.Recv()
	close(peer.release)
	require.NoError(t, err)
	require.EqualValues(t, 7, ack.AckSequence)
	require.NoError(t, receiveReplayEOFTest(t, ctx, sent))
	// Loss of this RPC cannot abandon an offered batch after its ACK arrived.
	require.NoError(t, stream.CloseSend())
	require.ErrorIs(t, rpcCtx.Err(), context.Canceled)
}
