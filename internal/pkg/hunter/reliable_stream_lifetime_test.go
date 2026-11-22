//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// The generated gRPC client still owns the typed transport conversion. These
// barriers deliberately ignore cancellation until released, so cancellation or
// half-close cannot be mistaken for a real Send/Recv join.
type reliableLifetimeTransport struct {
	ctx                      context.Context
	identity                 *data.RawPacketIdentity
	ready                    atomic.Bool
	sendEntered, sendRelease chan struct{}
	recvEntered, recvRelease chan struct{}
	sendOnce, recvOnce       sync.Once
	closed                   atomic.Uint32
}

func (s *reliableLifetimeTransport) Header() (metadata.MD, error) { return nil, nil }
func (s *reliableLifetimeTransport) Trailer() metadata.MD         { return nil }
func (s *reliableLifetimeTransport) Context() context.Context     { return s.ctx }
func (s *reliableLifetimeTransport) CloseSend() error             { s.closed.Add(1); return nil }
func (s *reliableLifetimeTransport) SendMsg(value any) error {
	message := value.(*data.ReliablePacketMessage)
	if message.Batch == nil {
		s.identity = proto.Clone(message.Identity).(*data.RawPacketIdentity)
		return nil
	}
	s.sendOnce.Do(func() { close(s.sendEntered) })
	<-s.sendRelease
	return errors.New("transport stopped without receipt")
}
func (s *reliableLifetimeTransport) RecvMsg(value any) error {
	if s.ready.CompareAndSwap(false, true) {
		proto.Merge(value.(*data.ReliablePacketControl), &data.ReliablePacketControl{ProtocolVersion: 1, Identity: s.identity, Control: &data.StreamControl{}})
		return nil
	}
	s.recvOnce.Do(func() { close(s.recvEntered) })
	<-s.recvRelease
	return context.Canceled
}

type reliableLifetimeConnection struct{ transport *reliableLifetimeTransport }

func (c reliableLifetimeConnection) Invoke(context.Context, string, any, any, ...grpc.CallOption) error {
	return errors.New("unexpected unary RPC")
}
func (c reliableLifetimeConnection) NewStream(ctx context.Context, _ *grpc.StreamDesc, method string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	if method != data.ReliablePacketService_StreamReliablePackets_FullMethodName {
		return nil, errors.New("unexpected stream")
	}
	c.transport.ctx = ctx
	return c.transport, nil
}

func TestHunterReliableFactoryRetainsOnePayloadOwnerAcrossReconnectsUntilRealJoins(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "raw"), SourceID: "edge", DestinationID: "receiver", AckScope: packetspool.Receiver, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	stored, err := spool.Enqueue(&data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{{Data: []byte("retained-source-payload")}}})
	require.NoError(t, err)
	require.True(t, stored.Committed)
	id := spool.Identity()
	pool := payloadbudget.New(1 << 20)
	h := &Hunter{packetSpool: spool, forwardingPayloadPool: pool}
	epoch := pool.OwnerEpoch()
	var prior *packetforwarding.Stream
	for generation := 0; generation < 2; generation++ {
		lifetime, cancel := context.WithCancel(t.Context())
		transport := &reliableLifetimeTransport{sendEntered: make(chan struct{}), sendRelease: make(chan struct{}), recvEntered: make(chan struct{}), recvRelease: make(chan struct{})}
		releaseSend := sync.OnceFunc(func() { close(transport.sendRelease) })
		releaseRecv := sync.OnceFunc(func() { close(transport.recvRelease) })
		stream, err := h.openReliablePacketStream(lifetime, lifetime, reliableLifetimeConnection{transport})
		require.NoError(t, err)
		owner := stream.(*packetforwarding.Stream)
		require.NoError(t, owner.Send(&data.PacketBatch{HunterId: "edge"}))
		_, err = owner.Recv()
		require.NoError(t, err)
		senderDone := make(chan error, 1)
		receiverDone := make(chan error, 1)
		go func() {
			_, err := owner.SendNext(lifetime, func(context.Context) error { return nil }, time.Hour)
			senderDone <- err
		}()
		go func() { _, err := owner.Recv(); receiverDone <- err }()
		// Always release and join before the persistent store's cleanup, even if
		// an assertion below fails. The buffers carry no receipt or synthetic ACK.
		var senderErr, receiverErr error
		var senderJoined, receiverJoined bool
		var joinOnce sync.Once
		join := func() {
			joinOnce.Do(func() {
				cancel()
				releaseSend()
				releaseRecv()
				if !senderJoined {
					senderErr = <-senderDone
					senderJoined = true
				}
				if !receiverJoined {
					receiverErr = <-receiverDone
					receiverJoined = true
				}
				owner.RetireAfterJoin()
			})
		}
		t.Cleanup(join)
		select {
		case <-transport.sendEntered:
		case <-time.After(time.Second):
			t.Fatal("actual durable sender did not enter Send")
		}
		select {
		case <-transport.recvEntered:
		case <-time.After(time.Second):
			t.Fatal("actual receipt receiver did not enter Recv")
		}
		held := pool.Snapshot().Bytes
		require.Positive(t, held, "Hunter factory must bind the run's real pool before bounded replay")
		require.Equal(t, epoch, pool.OwnerEpoch())
		require.NoError(t, spool.CheckIdentity(id), "store remains owned while either transport worker is alive")
		if prior != nil {
			prior.RetireAfterJoin()
			require.Equal(t, held, pool.Snapshot().Bytes, "retired predecessor cannot refund replacement ownership")
		}
		cancel()
		releaseSend()
		senderErr = <-senderDone
		senderJoined = true
		require.Error(t, senderErr)
		require.NoError(t, owner.CloseSend())
		require.EqualValues(t, 1, transport.closed.Load())
		require.Positive(t, pool.Snapshot().Bytes, "half-close and sender exit cannot release the receiver's expected clone")
		require.NoError(t, spool.CheckIdentity(id))
		releaseRecv()
		receiverErr = <-receiverDone
		receiverJoined = true
		require.ErrorIs(t, receiverErr, context.Canceled)
		join()
		require.Zero(t, pool.Snapshot().Bytes)
		require.NoError(t, spool.CheckIdentity(id))
		require.Equal(t, id, spool.Identity())
		require.Equal(t, 1, spool.Status().PendingRecords)
		require.Zero(t, spool.Status().AckedSequence)
		prior = owner
	}
	require.NoError(t, spool.Close())
	reopened, err := packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, reopened.Close()) }()
	require.Equal(t, id, reopened.Identity())
	require.Equal(t, 1, reopened.Status().PendingRecords)
	require.Zero(t, reopened.Status().AckedSequence)
}
