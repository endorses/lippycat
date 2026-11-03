//go:build hunter || all

package packetforwarding

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type progressRawWire struct {
	grpc.ClientStream
	sent    chan *data.ReliablePacketMessage
	control chan *data.ReliablePacketControl
}

func (w *progressRawWire) Send(message *data.ReliablePacketMessage) error {
	w.sent <- proto.Clone(message).(*data.ReliablePacketMessage)
	return nil
}
func (w *progressRawWire) Recv() (*data.ReliablePacketControl, error) { return <-w.control, nil }

type rawProgressFixture struct {
	stream *Stream
	wire   *progressRawWire
	spool  *packetspool.Spool
	signer *packetreceipt.Signer
}

func newRawProgressFixture(t *testing.T, policy packetspool.ExhaustionPolicy, clock func() time.Time, maxAge time.Duration) *rawProgressFixture {
	t.Helper()
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: packetspool.Private, MaxRecords: 1, Policy: policy, Clock: clock, MaxAge: maxAge}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	signer, verifier := rawAuthority(t)
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	wire := &progressRawWire{sent: make(chan *data.ReliablePacketMessage, 8), control: make(chan *data.ReliablePacketControl, 1)}
	stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, spool: spool, identity: identity, verifier: verifier, ready: true, flow: data.FlowControl_FLOW_PAUSE, changed: make(chan struct{}, 1), cancel: func() {}}
	return &rawProgressFixture{stream, wire, spool, signer}
}
func (f *rawProgressFixture) enqueue(t *testing.T, value byte) {
	t.Helper()
	_, err := f.spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{value}, LinkType: 1}}})
	require.NoError(t, err)
}
func (f *rawProgressFixture) next(t *testing.T) *data.ReliablePacketMessage {
	t.Helper()
	select {
	case message := <-f.wire.sent:
		return message
	case <-time.After(3 * time.Second):
		t.Fatal("raw progress message not sent")
		return nil
	}
}
func (f *rawProgressFixture) receipt(t *testing.T, message *data.ReliablePacketMessage) *data.RawPacketReceipt {
	t.Helper()
	receipt := &data.RawPacketReceipt{Identity: f.stream.identity, LossGeneration: message.LossGeneration, Losses: message.Losses}
	if message.Batch != nil {
		receipt.Sequence = message.Batch.Sequence
		digest, err := packetreceipt.BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt.ContentSha256 = digest
	}
	require.NoError(t, f.signer.Sign(receipt))
	return receipt
}
func (f *rawProgressFixture) receive(receipt *data.RawPacketReceipt) error {
	f.wire.control <- &data.ReliablePacketControl{ProtocolVersion: 1, Identity: f.stream.identity, Receipt: receipt}
	_, err := f.stream.Recv()
	return err
}

type rawProgressResult struct {
	count uint64
	err   error
}

func runRawProgress(t *testing.T, f *rawProgressFixture, wait func(context.Context) error) (context.CancelFunc, <-chan rawProgressResult) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan rawProgressResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		count, err := f.stream.SendNext(ctx, wait, 3*time.Second)
		done <- rawProgressResult{count, err}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(4 * time.Second):
			t.Error("raw sender did not join cleanup")
		}
	})
	return cancel, done
}
func awaitRawProgress(t *testing.T, done <-chan rawProgressResult) rawProgressResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("raw sender did not finish")
		return rawProgressResult{}
	}
}

func TestPausedRawLossProgressPreservesPayloadAndExactReceiptSnapshots(t *testing.T) {
	now := time.Now()
	f := newRawProgressFixture(t, packetspool.DropNew, func() time.Time { return now }, 0)
	f.enqueue(t, 1)
	entered := make(chan struct{}, 8)
	resume := make(chan struct{})
	var admissions atomic.Int32
	_, done := runRawProgress(t, f, func(ctx context.Context) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resume:
			admissions.Add(1)
			return nil
		}
	})
	<-entered
	f.enqueue(t, 2)
	first := f.next(t)
	require.Nil(t, first.Batch)
	require.Equal(t, uint64(2), first.Losses[0].First)
	f.enqueue(t, 3)
	bad := &data.RawPacketReceipt{Identity: f.stream.identity, LossGeneration: first.LossGeneration, Losses: []*data.RawPacketLossRange{{First: 3, Last: 3}}}
	require.NoError(t, f.signer.Sign(bad))
	before := f.spool.Status()
	require.Error(t, f.receive(bad))
	require.Equal(t, before, f.spool.Status())
	firstReceipt := f.receipt(t, first)
	require.NoError(t, f.receive(firstReceipt))
	second := f.next(t)
	require.Nil(t, second.Batch)
	require.Greater(t, second.LossGeneration, first.LossGeneration)
	require.Equal(t, uint64(3), second.Losses[0].First)
	before = f.spool.Status()
	require.NoError(t, f.receive(firstReceipt))
	require.Equal(t, before, f.spool.Status(), "repeated old receipt cannot confirm newer loss")
	require.NoError(t, f.receive(f.receipt(t, second)))
	require.True(t, f.spool.Contains(1))
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	require.Zero(t, admissions.Load())
	select {
	case result := <-done:
		t.Fatalf("loss-only progress returned a data delivery: %+v", result)
	default:
	}
	close(resume)
	batch := f.next(t)
	require.NotNil(t, batch.Batch)
	require.Equal(t, uint64(1), batch.Batch.Sequence)
	require.NoError(t, f.receive(f.receipt(t, batch)))
	result := awaitRawProgress(t, done)
	require.NoError(t, result.err)
	require.Equal(t, uint64(1), result.count)
	require.Equal(t, int32(1), admissions.Load())
	require.Zero(t, f.spool.Status().PendingRecords)
}

func TestBlockedRawCandidateIsRevalidatedAfterEvictionOrExpiry(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "evicted", true: "expired"}[expired], func(t *testing.T) {
			var now atomic.Int64
			now.Store(time.Now().UnixNano())
			maxAge := time.Duration(0)
			if expired {
				maxAge = time.Second
			}
			f := newRawProgressFixture(t, packetspool.DropOldest, func() time.Time { return time.Unix(0, now.Load()) }, maxAge)
			f.enqueue(t, 1)
			entered := make(chan struct{}, 8)
			resume := make(chan struct{})
			cancel, done := runRawProgress(t, f, func(ctx context.Context) error {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-resume:
					return nil
				}
			})
			<-entered
			if expired {
				now.Add(int64(2 * time.Second))
			} else {
				f.enqueue(t, 2)
			}
			loss := f.next(t)
			require.Nil(t, loss.Batch)
			require.Equal(t, uint64(1), loss.Losses[0].First)
			require.NoError(t, f.receive(f.receipt(t, loss)))
			close(resume)
			if expired {
				cancel()
				result := awaitRawProgress(t, done)
				require.ErrorIs(t, result.err, context.Canceled)
				require.Zero(t, result.count)
				require.Empty(t, f.wire.sent)
			} else {
				batch := f.next(t)
				require.Equal(t, uint64(2), batch.Batch.Sequence)
				require.NoError(t, f.receive(f.receipt(t, batch)))
				result := awaitRawProgress(t, done)
				require.NoError(t, result.err)
				require.Equal(t, uint64(1), result.count)
			}
		})
	}
}

func TestRawAdmissionRetriesOnlyItsOwnDeadline(t *testing.T) {
	permanent := errors.New("admission failed")
	for _, cause := range []error{context.DeadlineExceeded, permanent, errors.Join(context.DeadlineExceeded, permanent)} {
		t.Run(cause.Error(), func(t *testing.T) {
			f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
			f.enqueue(t, 1)
			var calls atomic.Int32
			_, done := runRawProgress(t, f, func(context.Context) error { calls.Add(1); return cause })
			result := awaitRawProgress(t, done)
			require.True(t, cause == result.err, "admission cause must propagate unchanged")
			require.Zero(t, result.count)
			require.Equal(t, int32(1), calls.Load())
			require.True(t, f.spool.Contains(1))
			require.Empty(t, f.wire.sent)
		})
	}
}

func TestRawAdmissionParentCancellationPreservesPendingData(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	entered := make(chan struct{})
	var once atomic.Bool
	cancel, done := runRawProgress(t, f, func(ctx context.Context) error {
		if once.CompareAndSwap(false, true) {
			close(entered)
		}
		<-ctx.Done()
		return ctx.Err()
	})
	<-entered
	cancel()
	result := awaitRawProgress(t, done)
	require.ErrorIs(t, result.err, context.Canceled)
	require.Zero(t, result.count)
	require.True(t, f.spool.Contains(1))
	require.Empty(t, f.wire.sent)
}
