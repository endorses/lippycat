//go:build hunter || all

package packetforwarding

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestDirectReliableExpectedCloneCredit(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 7)
	batches, err := f.spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	batch := batches[0]
	size := uint64(proto.Size(batch))
	f.stream.payloadPool = payloadbudget.New(size - 1)
	require.ErrorIs(t, f.stream.Send(batch), payloadbudget.ErrTooLarge)
	require.Nil(t, f.stream.expected)
	require.Empty(t, f.wire.sent)
	require.Zero(t, f.stream.payloadPool.Snapshot().Bytes)
	pool := payloadbudget.New(size)
	f.stream.payloadPool = pool
	require.NoError(t, f.stream.Send(batch))
	message := f.next(t)
	require.Equal(t, size, pool.Snapshot().Bytes)
	require.Equal(t, size, pool.ReservationSnapshot().DiskCreditBytes)
	// The caller's immutable batch and expected clone are distinct allocations.
	require.NotSame(t, batch, f.stream.expected)
	require.True(t, proto.Equal(batch, f.stream.expected))
	require.NoError(t, f.receive(f.receipt(t, message)))
	require.Zero(t, pool.Snapshot().Bytes)
	require.Nil(t, f.stream.expected)
	f.stream.RetireAfterJoin()
	f.stream.RetireAfterJoin()
	require.ErrorIs(t, f.stream.Send(&data.PacketBatch{}), context.Canceled)
	require.Zero(t, pool.Snapshot().Bytes)
}

type creditBlockedWire struct {
	grpc.ClientStream
	entered chan *data.ReliablePacketMessage
	release chan struct{}
	closed  atomic.Bool
	control chan *data.ReliablePacketControl
}

func (w *creditBlockedWire) Send(message *data.ReliablePacketMessage) error {
	w.entered <- message
	<-w.release
	return errors.New("held send failed")
}
func (w *creditBlockedWire) Recv() (*data.ReliablePacketControl, error) {
	return <-w.control, nil
}
func (w *creditBlockedWire) CloseSend() error { w.closed.Store(true); return nil }

func TestReplayCreditSurvivesBlockedSendAndOwnerRetirement(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	pool := payloadbudget.New(1 << 20)
	f.stream.payloadPool = pool
	wire := &creditBlockedWire{entered: make(chan *data.ReliablePacketMessage, 1), release: make(chan struct{}), control: make(chan *data.ReliablePacketControl, 1)}
	f.stream.ReliablePacketService_StreamReliablePacketsClient = wire
	_, done := runRawProgress(t, f, func(context.Context) error { return nil })
	var message *data.ReliablePacketMessage
	select {
	case message = <-wire.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("send not entered")
	}
	held := pool.Snapshot().Bytes
	require.Positive(t, held)
	require.Equal(t, held, pool.ReservationSnapshot().DiskCreditBytes)
	require.NoError(t, f.stream.CloseSend())
	require.Equal(t, held, pool.Snapshot().Bytes, "half-close cannot retire active wire or verifier bytes")
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	close(wire.release)
	require.ErrorContains(t, awaitRawProgress(t, done).err, "held send failed")
	require.Equal(t, held, pool.Snapshot().Bytes, "sender completion leaves expected clone owned by receiver")
	require.True(t, proto.Equal(message.Batch, f.stream.expected))
	f.stream.RetireAfterJoin()
	f.stream.RetireAfterJoin()
	require.Zero(t, pool.Snapshot().Bytes)
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	retained, err := f.spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.True(t, proto.Equal(message.Batch, retained[0]), "retirement changes no signed retained contents")
}

func TestReplayCreditACKCannotReleasePendingSend(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	pool := payloadbudget.New(1 << 20)
	f.stream.payloadPool = pool
	wire := &creditBlockedWire{entered: make(chan *data.ReliablePacketMessage, 1), release: make(chan struct{}), control: make(chan *data.ReliablePacketControl, 1)}
	f.stream.ReliablePacketService_StreamReliablePacketsClient = wire
	_, done := runRawProgress(t, f, func(context.Context) error { return nil })
	message := <-wire.entered
	held := pool.Snapshot().Bytes
	// A real verified ACK may arrive before the Send call returns. The sender's
	// local reference still owns the prepaid bytes after expected is cleared.
	wire.control <- &data.ReliablePacketControl{ProtocolVersion: 1, Identity: f.stream.identity, Receipt: f.receipt(t, message)}
	_, err := f.stream.Recv()
	require.NoError(t, err)
	require.Nil(t, f.stream.expected)
	require.Positive(t, held)
	require.Equal(t, held, pool.Snapshot().Bytes, "ACK cannot release the still-running Send's pending reference")
	close(wire.release)
	require.Error(t, awaitRawProgress(t, done).err)
	require.Zero(t, pool.Snapshot().Bytes)
	f.stream.RetireAfterJoin()
}

func TestReplayBudgetFullDoesNotConsumeCustody(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	f.enqueue(t, 2) // Refused new custody creates independent signed loss progress.
	pool := payloadbudget.New(1 << 20)
	f.stream.payloadPool = pool
	occupied, err := pool.TryCredit(1 << 20)
	require.NoError(t, err)
	cancel, done := runRawProgress(t, f, func(context.Context) error { t.Error("unadmitted replay reached pacing"); return nil })
	loss := f.next(t)
	require.Nil(t, loss.Batch)
	require.NotEmpty(t, loss.Losses)
	require.NoError(t, f.receive(f.receipt(t, loss)))
	// Store admission proves the same owner has no capacity, without consuming it.
	_, err = f.spool.NextBatchAfterWithAdmission(0, func(n uint64) error { _, e := pool.TryCredit(3 * n); return e })
	require.ErrorIs(t, err, payloadbudget.ErrFull)
	cancel()
	require.ErrorIs(t, awaitRawProgress(t, done).err, context.Canceled)
	require.Empty(t, f.wire.sent)
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	require.Nil(t, f.stream.expected)
	occupied.Close()
	require.Zero(t, pool.Snapshot().Bytes)
	_, resumed := runRawProgress(t, f, func(context.Context) error { return nil })
	message := f.next(t)
	require.Positive(t, pool.Snapshot().Bytes)
	require.NoError(t, f.receive(f.receipt(t, message)))
	require.NoError(t, awaitRawProgress(t, resumed).err)
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestReplayTooLargeLeavesCustodyAndNoReservation(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	f.stream.payloadPool = payloadbudget.New(1)
	_, done := runRawProgress(t, f, func(context.Context) error { t.Error("impossible admission reached pacing"); return nil })
	require.ErrorIs(t, awaitRawProgress(t, done).err, payloadbudget.ErrTooLarge)
	require.Zero(t, f.stream.payloadPool.Snapshot().Bytes)
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	require.Empty(t, f.wire.sent)
	require.Nil(t, f.stream.expected)
	f.stream.RetireAfterJoin()
}

func TestBudgetedPendingReplayExpiryAndEvictionRefund(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "eviction", true: "expiry"}[expired], func(t *testing.T) {
			var now atomic.Int64
			now.Store(time.Unix(100, 0).UnixNano())
			age := time.Duration(0)
			if expired {
				age = time.Second
			}
			f := newRawProgressFixture(t, packetspool.DropOldest, func() time.Time { return time.Unix(0, now.Load()) }, age)
			f.enqueue(t, 1)
			pool := payloadbudget.New(1 << 20)
			f.stream.payloadPool = pool
			entered := make(chan struct{}, 8)
			cancel, done := runRawProgress(t, f, func(ctx context.Context) error {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			})
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("decoded candidate never reached paused admission")
			}
			held := pool.Snapshot().Bytes
			require.Positive(t, held)
			require.Nil(t, f.stream.expected)
			if expired {
				now.Add(int64(2 * time.Second))
			} else {
				f.enqueue(t, 2)
			}
			loss := f.next(t)
			require.Nil(t, loss.Batch)
			require.EqualValues(t, 1, loss.Losses[0].First)
			require.Equal(t, held, pool.Snapshot().Bytes, "decoded pending bytes stay charged until the pending reference is discarded")
			// Changes only closes on a release/close, so this observes the actual old
			// candidate refund even if an evicted record's successor is loaded next.
			refunded := pool.Changes()
			require.NoError(t, f.receive(f.receipt(t, loss)))
			select {
			case <-refunded:
			case <-time.After(3 * time.Second):
				t.Fatal("removed candidate credit was not refunded")
			}
			cancel()
			result := awaitRawProgress(t, done)
			require.ErrorIs(t, result.err, context.Canceled)
			require.Zero(t, pool.Snapshot().Bytes)
			require.Nil(t, f.stream.expected)
			require.Empty(t, f.wire.sent)
			if expired {
				require.Zero(t, f.spool.Status().PendingRecords)
			} else {
				require.True(t, f.spool.Contains(2))
				require.Equal(t, 1, f.spool.Status().PendingRecords)
			}
			require.Zero(t, f.spool.Status().PendingLosses)
			f.stream.RetireAfterJoin()
			f.stream.RetireAfterJoin()
			require.Zero(t, pool.Snapshot().Bytes, "retirement cannot refund the removed pending reference twice")
		})
	}
}

func TestBudgetedReplayReadFailureRefundsActualCredit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	config := packetspool.Config{Directory: dir, SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: packetspool.Private, Clock: func() time.Time { return time.Unix(100, 0) }}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained original")}}})
	require.NoError(t, err)
	files, err := filepath.Glob(filepath.Join(dir, "*.packetbatch"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	original, err := os.ReadFile(files[0])
	require.NoError(t, err)
	before := spool.Status()
	// Corrupt the committed bytes without changing the durable state. Status
	// remains committed custody; the authenticated read must fail after admission.
	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 1
	require.NoError(t, os.WriteFile(files[0], corrupt, 0600))
	wire := &progressRawWire{sent: make(chan *data.ReliablePacketMessage, 1), control: make(chan *data.ReliablePacketControl, 1)}
	stream := deliveryStream(t, spool, nil, wire)
	pool := payloadbudget.New(1 << 20)
	stream.payloadPool = pool
	changed := pool.Changes()
	_, err = stream.SendNext(t.Context(), func(context.Context) error { t.Error("failed read reached payload admission"); return nil }, time.Second)
	require.Error(t, err)
	select {
	case <-changed:
	default:
		t.Fatal("read failure did not release an actual prepaid reservation")
	}
	require.Zero(t, pool.Snapshot().Bytes)
	require.Nil(t, stream.expected)
	require.Empty(t, wire.sent)
	require.Equal(t, before, spool.Status())
	require.NoError(t, os.WriteFile(files[0], original, 0600))
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, []byte("retained original"), batches[0].Packets[0].Data)
	stream.RetireAfterJoin()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestBudgetedPendingReplayCancellationRefund(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	pool := payloadbudget.New(1 << 20)
	f.stream.payloadPool = pool
	entered := make(chan struct{}, 1)
	cancel, done := runRawProgress(t, f, func(ctx context.Context) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	})
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("pending admission not reached")
	}
	require.Positive(t, pool.Snapshot().Bytes)
	require.Nil(t, f.stream.expected)
	cancel()
	require.ErrorIs(t, awaitRawProgress(t, done).err, context.Canceled)
	require.Zero(t, pool.Snapshot().Bytes)
	require.True(t, f.spool.Contains(1))
	require.Empty(t, f.wire.sent)
	f.stream.RetireAfterJoin()
	require.Zero(t, pool.Snapshot().Bytes)
}
