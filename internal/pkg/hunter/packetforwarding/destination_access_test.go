//go:build hunter || all

package packetforwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func retainedAccessBatch(t *testing.T, f *rawProgressFixture) *data.PacketBatch {
	t.Helper()
	batches, err := f.spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	return batches[0]
}

func TestBlockedRawSendCannotRegisterPublishOrCountPayload(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	batch := retainedAccessBatch(t, f)
	counters, err := NewDeliveryCounters(f.spool)
	require.NoError(t, err)
	f.stream.counters = counters
	_, before := counters.SnapshotWithSpool()
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := f.spool.Status().DestinationAccess
	require.ErrorIs(t, f.stream.Send(batch), packetspool.ErrDestinationBlocked)
	require.Nil(t, f.stream.expected)
	require.Empty(t, f.wire.sent)
	_, after := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(before, after))
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	require.Zero(t, f.spool.Status().AckedSequence)
	// Even a signed receipt cannot retire a candidate that never passed admission.
	receipt := f.receipt(t, &data.ReliablePacketMessage{Batch: batch})
	require.ErrorContains(t, f.receive(receipt), "unexpected durable raw receipt")
	require.Equal(t, blocked, f.spool.Status().DestinationAccess)
}

func TestAdmittedRawReceiptCanSettleCustodyAfterDestinationBlock(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	counters, err := NewDeliveryCounters(f.spool)
	require.NoError(t, err)
	f.stream.counters = counters
	require.NoError(t, f.stream.Send(retainedAccessBatch(t, f)))
	message := f.next(t)
	require.NotNil(t, message.Batch)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	blocked := f.spool.Status().DestinationAccess
	receipt := f.receipt(t, message)
	require.NoError(t, f.receive(receipt))
	require.Zero(t, f.spool.Status().PendingRecords)
	require.EqualValues(t, 1, f.spool.Status().AckedSequence)
	_, beforeRepeat := counters.SnapshotWithSpool()
	require.NoError(t, f.receive(receipt))
	require.Equal(t, blocked, f.spool.Status().DestinationAccess)
	// Duplicate receipt observations remain distinct from unique custody delivery.
	_, afterRepeat := counters.SnapshotWithSpool()
	require.Equal(t, beforeRepeat.AcknowledgedBatches, afterRepeat.AcknowledgedBatches)
	require.Equal(t, beforeRepeat.AcknowledgedPacketProducts, afterRepeat.AcknowledgedPacketProducts)
	require.Equal(t, beforeRepeat.ExactDuplicateBatchReceipts+1, afterRepeat.ExactDuplicateBatchReceipts)
	require.ErrorIs(t, f.spool.AuthorizePayload(f.stream.identity), packetspool.ErrDestinationBlocked)
}

func TestBlockedRawSenderKeepsLossCustodyAndResumesSamePayload(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	f.enqueue(t, 2) // Bounded retention already owns exact drop-new loss.
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := f.spool.Status().DestinationAccess
	var waits atomic.Uint32
	_, done := runRawProgress(t, f, func(context.Context) error { waits.Add(1); return nil })
	loss := f.next(t)
	require.Nil(t, loss.Batch)
	require.EqualValues(t, 2, loss.Losses[0].First)
	require.EqualValues(t, 2, loss.Losses[0].Last)
	require.NoError(t, f.receive(f.receipt(t, loss)))
	require.Equal(t, blocked, f.spool.Status().DestinationAccess)
	require.Equal(t, 1, f.spool.Status().PendingRecords)
	require.Zero(t, f.spool.Status().PendingLosses)
	select {
	case message := <-f.wire.sent:
		t.Fatalf("blocked sender published unexpected message: %T", message)
	case <-time.After(2 * rawProgressInterval):
	}
	require.Zero(t, waits.Load(), "already blocked custody must not consume admission or pacing")
	// This lower-level test supplies the caller's completed authentication result;
	// authentication and explicit operator intent are separate connection hooks.
	require.NoError(t, f.spool.EnableDestinationAfterAuthentication(f.spool.Identity(), blocked))
	message := f.next(t)
	require.NotNil(t, message.Batch)
	require.Equal(t, []byte{1}, message.Batch.Packets[0].Data)
	require.EqualValues(t, 1, message.Batch.Sequence)
	require.NoError(t, f.receive(f.receipt(t, message)))
	result := awaitRawProgress(t, done)
	require.NoError(t, result.err)
	require.EqualValues(t, 1, result.count)
	require.Zero(t, f.spool.Status().PendingRecords)
	require.Empty(t, f.wire.sent)
}

func TestRawDestinationBlockDuringAdmissionFencesSelectedPayload(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	counters, err := NewDeliveryCounters(f.spool)
	require.NoError(t, err)
	f.stream.counters = counters
	_, before := counters.SnapshotWithSpool()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var waits atomic.Uint32
	cancel, done := runRawProgress(t, f, func(ctx context.Context) error {
		waits.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("selected payload did not reach admission")
	}
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	close(release)
	select {
	case <-f.wire.sent:
		t.Fatal("payload crossed destination block during admission")
	case <-time.After(2 * rawProgressInterval):
	}
	cancel()
	result := awaitRawProgress(t, done)
	require.ErrorIs(t, result.err, context.Canceled)
	require.Zero(t, result.count)
	require.EqualValues(t, 1, waits.Load(), "blocked retry must park without consuming another admission")
	require.Nil(t, f.stream.expected)
	_, after := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(before, after))
	require.Equal(t, 1, f.spool.Status().PendingRecords)
}
