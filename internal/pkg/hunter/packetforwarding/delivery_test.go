//go:build hunter || all

package packetforwarding

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func deliverySpool(t *testing.T, maxRecords int) *packetspool.Spool {
	t.Helper()
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: maxRecords, Policy: packetspool.DropNew}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	return spool
}

func deliveryStream(t *testing.T, spool *packetspool.Spool, counters *DeliveryCounters, wire data.ReliablePacketService_StreamReliablePacketsClient) *Stream {
	t.Helper()
	id := spool.Identity()
	return &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, spool: spool, counters: counters, identity: &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}, changed: make(chan struct{}, 1), ready: true}
}

type failingDeliverySend struct {
	grpc.ClientStream
	calls int
}

func (s *failingDeliverySend) Send(*data.ReliablePacketMessage) error {
	s.calls++
	return errors.New("wire failed")
}
func (s *failingDeliverySend) Recv() (*data.ReliablePacketControl, error) {
	return nil, errors.New("unused")
}

func TestDeliveryAttemptsAreActualWireCallsAcrossStreamReplacement(t *testing.T) {
	spool := deliverySpool(t, 0)
	counters, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	wire := &failingDeliverySend{}
	s := deliveryStream(t, spool, counters, wire)
	// Readiness is a wire call, but never a packet-product or loss attempt.
	require.Error(t, s.Send(&data.PacketBatch{}))
	batch := &data.PacketBatch{HunterId: s.identity.SourceId, ProducerSessionId: s.identity.ProducerSessionId, CaptureEpoch: s.identity.CaptureEpoch, Sequence: 3, Packets: []*data.CapturedPacket{{Data: []byte{1}}, {Data: []byte{2}}}}
	require.Error(t, s.Send(batch)) // Failed underlying Send still counts.
	s = deliveryStream(t, spool, counters, wire)
	require.Error(t, s.Send(batch)) // Shared observer remembers latest sequence.
	batch.Sequence = 1
	require.Error(t, s.Send(batch)) // Lower sequence is unknown, never inferred repeat.
	batch.Sequence = 4
	require.Error(t, s.Send(batch))
	before, values := counters.SnapshotWithSpool()
	require.EqualValues(t, 4, values.BatchSendAttempts)
	require.EqualValues(t, 8, values.PacketProductSendAttempts)
	require.EqualValues(t, 1, values.RepeatBatchSendAttempts)
	require.EqualValues(t, 2, values.RepeatPacketProductSendAttempts)
	require.EqualValues(t, 1, values.UnclassifiedBatchSendAttempts)
	require.EqualValues(t, 2, values.UnclassifiedPacketProductSendAttempts)
	require.Zero(t, values.LossSendAttempts)
	require.Equal(t, 5, wire.calls)
	// Validation failures do not reach the transport or affect metrics.
	batch.HunterId = "other"
	require.Error(t, s.Send(batch))
	after, afterValues := counters.SnapshotWithSpool()
	require.Equal(t, before, after)
	require.True(t, proto.Equal(values, afterValues))
	require.Equal(t, 5, wire.calls)
}

func TestDeliveryBlockedAdmissionAndLossOnlyCalls(t *testing.T) {
	for _, loss := range []bool{false, true} {
		t.Run(map[bool]string{false: "blocked", true: "loss"}[loss], func(t *testing.T) {
			spool := deliverySpool(t, 1)
			_, err := spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
			require.NoError(t, err)
			if loss {
				_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{2}}}})
				require.NoError(t, err)
			}
			counters, err := NewDeliveryCounters(spool)
			require.NoError(t, err)
			wire := &failingDeliverySend{}
			s := deliveryStream(t, spool, counters, wire)
			s.cancel = func() {}
			sentinel := errors.New("admission blocked")
			_, err = s.SendNext(context.Background(), func(context.Context) error { return sentinel }, time.Second)
			require.Error(t, err)
			_, values := counters.SnapshotWithSpool()
			require.Zero(t, values.BatchSendAttempts)
			require.Zero(t, values.PacketProductSendAttempts)
			require.Zero(t, values.AcknowledgedPacketProducts)
			if loss {
				require.EqualValues(t, 1, values.LossSendAttempts)
				require.Equal(t, 1, wire.calls)
			} else {
				require.ErrorIs(t, err, sentinel)
				require.Zero(t, wire.calls)
				require.Zero(t, values.LossSendAttempts)
			}
		})
	}
}

func TestDeliveryReceiptCountsCommitDespiteCanceledWaiterAndOnlyExactDuplicates(t *testing.T) {
	spool := deliverySpool(t, 0)
	_, err := spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{1}}, {Data: []byte{2}}}})
	require.NoError(t, err)
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	var forwarded uint64
	counters, err := NewDeliveryCountersWithForwarded(spool, func(count uint64) { forwarded += count })
	require.NoError(t, err)
	wire := &rawControlStream{}
	s := deliveryStream(t, spool, counters, wire)
	signer, verifier := rawAuthority(t)
	s.verifier = verifier
	require.NoError(t, s.Send(batches[0]))
	require.Zero(t, forwarded, "a successful wire send does not establish custody")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, s.waitReceipt(canceled, batches[0].Sequence, 0), context.Canceled)
	digest, err := packetreceipt.BatchDigest(batches[0])
	require.NoError(t, err)
	receipt := &data.RawPacketReceipt{Identity: s.identity, Sequence: batches[0].Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: s.identity, Receipt: receipt}
	_, err = s.Recv()
	require.NoError(t, err)
	status, values := counters.SnapshotWithSpool()
	require.Zero(t, status.PendingRecords)
	require.EqualValues(t, 1, values.AcknowledgedBatches)
	require.EqualValues(t, 2, values.AcknowledgedPacketProducts)
	<-s.changed
	_, err = s.Recv()
	require.NoError(t, err)
	require.Empty(t, s.changed)
	_, values = counters.SnapshotWithSpool()
	require.EqualValues(t, 1, values.ExactDuplicateBatchReceipts)
	require.EqualValues(t, 1, values.AcknowledgedBatches)
	// Invalid attached controls and changed signatures are not authenticated duplicates.
	wire.control.Control = &data.StreamControl{FlowControl: data.FlowControl(99)}
	_, err = s.Recv()
	require.Error(t, err)
	wire.control.Control = nil
	wire.control.Receipt = proto.Clone(receipt).(*data.RawPacketReceipt)
	wire.control.Receipt.Signature[0] ^= 1
	_, err = s.Recv()
	require.Error(t, err)
	_, after := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(values, after))
	require.EqualValues(t, 2, forwarded, "canceled waiter and duplicate/invalid receipts cannot lose or repeat delivery")
}

func TestDeliveryLossReceiptsNeverCountPacketProducts(t *testing.T) {
	spool := deliverySpool(t, 1)
	for i := byte(1); i <= 2; i++ {
		_, err := spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{i}}}})
		require.NoError(t, err)
	}
	var forwarded uint64
	counters, err := NewDeliveryCountersWithForwarded(spool, func(count uint64) { forwarded += count })
	require.NoError(t, err)
	wire := &rawControlStream{}
	s := deliveryStream(t, spool, counters, wire)
	signer, verifier := rawAuthority(t)
	s.verifier = verifier
	snapshot, err := spool.PendingLosses()
	require.NoError(t, err)
	s.lossSnapshot = snapshot
	s.losses = &data.ReliablePacketMessage{LossGeneration: snapshot.Version}
	for _, r := range snapshot.Ranges {
		s.losses.Losses = append(s.losses.Losses, &data.RawPacketLossRange{First: r.First, Last: r.Last})
	}
	receipt := &data.RawPacketReceipt{Identity: s.identity, LossGeneration: snapshot.Version, Losses: s.losses.Losses}
	require.NoError(t, signer.Sign(receipt))
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: s.identity, Receipt: receipt}
	_, err = s.Recv()
	require.NoError(t, err)
	<-s.changed
	_, err = s.Recv()
	require.NoError(t, err)
	require.Empty(t, s.changed)
	_, values := counters.SnapshotWithSpool()
	require.EqualValues(t, 1, values.AcknowledgedLossReceipts)
	require.EqualValues(t, 1, values.ExactDuplicateLossReceipts)
	require.Zero(t, values.AcknowledgedBatches)
	require.Zero(t, values.AcknowledgedPacketProducts)
	require.Zero(t, forwarded, "loss-only receipts never deliver packet products")
}

func TestDeliveryOutcomeSaturationAndCoherentSnapshot(t *testing.T) {
	spool := deliverySpool(t, 0)
	counters, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	cleanup := errors.New("committed cleanup failed")
	called := 0
	err = counters.acknowledge(true, 2, func() (packetspool.AckOutcome, error) {
		called++
		return packetspool.AckOutcome{Advanced: true}, cleanup
	})
	require.ErrorIs(t, err, cleanup)
	require.Equal(t, 1, called)
	require.NoError(t, counters.acknowledge(true, 2, func() (packetspool.AckOutcome, error) { return packetspool.AckOutcome{}, nil }))
	_, values := counters.SnapshotWithSpool()
	require.EqualValues(t, 1, values.AcknowledgedBatches)
	require.EqualValues(t, 2, values.AcknowledgedPacketProducts)
	counters.values.BatchSendAttempts = math.MaxUint64
	counters.batchAttempt(1, 1)
	_, values = counters.SnapshotWithSpool()
	require.EqualValues(t, uint64(math.MaxUint64), values.BatchSendAttempts)
	require.True(t, values.Saturated)
	values.Epoch = "mutated snapshot"
	_, next := counters.SnapshotWithSpool()
	require.NotEqual(t, values.Epoch, next.Epoch)
	require.Len(t, next.Epoch, 32)
	replacement, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	_, fresh := replacement.SnapshotWithSpool()
	require.NotEqual(t, next.Epoch, fresh.Epoch)
	require.Zero(t, fresh.BatchSendAttempts)
	// Snapshot cannot cut through an acknowledgement's durable/metric boundary.
	entered, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = counters.acknowledge(false, 0, func() (packetspool.AckOutcome, error) {
			close(entered)
			<-release
			return packetspool.AckOutcome{Advanced: true}, nil
		})
	}()
	<-entered
	snapshotDone := make(chan struct{})
	go func() {
		defer close(snapshotDone)
		_, v := counters.SnapshotWithSpool()
		if v.AcknowledgedLossReceipts != 1 {
			t.Errorf("snapshot split acknowledgement: %v", v)
		}
	}()
	close(release)
	wg.Wait()
	<-snapshotDone
}

func TestDeliveryRejectsDifferentSpoolBeforeOpeningTransport(t *testing.T) {
	_, err := NewDeliveryCounters(nil)
	require.Error(t, err)
	first, second := deliverySpool(t, 0), deliverySpool(t, 0)
	counters, err := NewDeliveryCounters(first)
	require.NoError(t, err)
	// Nil connection deliberately proves that validation precedes transport setup.
	_, err = OpenWithSourceAndCounters(context.Background(), nil, second, nil, pipeline.SourceLiveCapture, counters)
	require.ErrorContains(t, err, "spool owner mismatch")
}

func TestDeliveryRecvCountsCommittedAckWhenCleanupFails(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "spool")
	config := packetspool.Config{Directory: directory, SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private"}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
	require.NoError(t, err)
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	var forwarded uint64
	counters, err := NewDeliveryCountersWithForwarded(spool, func(count uint64) { forwarded += count })
	require.NoError(t, err)
	wire := &rawControlStream{}
	s := deliveryStream(t, spool, counters, wire)
	signer, verifier := rawAuthority(t)
	s.verifier = verifier
	require.NoError(t, s.Send(batches[0]))
	digest, err := packetreceipt.BatchDigest(batches[0])
	require.NoError(t, err)
	receipt := &data.RawPacketReceipt{Identity: s.identity, Sequence: batches[0].Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: s.identity, Receipt: receipt}
	// Replace only this fixture's retired object with a directory. Checkpoint
	// publication remains possible, but secure object removal must fail.
	records, err := filepath.Glob(filepath.Join(directory, "*.packetbatch"))
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.NoError(t, os.Remove(records[0]))
	require.NoError(t, os.Mkdir(records[0], 0700))
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(records[0])) })
	_, err = s.Recv()
	require.ErrorIs(t, err, packetspool.ErrCleanup)
	status, values := counters.SnapshotWithSpool()
	require.Zero(t, status.PendingRecords)
	require.EqualValues(t, receipt.Sequence, status.AckedSequence)
	require.EqualValues(t, 1, values.AcknowledgedBatches)
	require.EqualValues(t, 1, values.AcknowledgedPacketProducts)
	// The cleanup failure does not count again if the same receipt is retried.
	_, err = s.Recv()
	require.ErrorIs(t, err, packetspool.ErrCleanup)
	_, after := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(values, after))
	require.EqualValues(t, 1, forwarded, "committed custody survives cleanup errors without double counting")
}

func TestDeliverySnapshotDoesNotExpireOrWriteSpool(t *testing.T) {
	now := time.Now()
	directory := filepath.Join(t.TempDir(), "spool")
	config := packetspool.Config{Directory: directory, SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private", MaxAge: time.Hour, Clock: func() time.Time { return now }}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
	require.NoError(t, err)
	counters, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	readFiles := func() map[string]string {
		t.Helper()
		entries, err := os.ReadDir(directory)
		require.NoError(t, err)
		files := make(map[string]string)
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			encoded, err := os.ReadFile(filepath.Join(directory, entry.Name()))
			require.NoError(t, err)
			files[entry.Name()] = string(encoded)
		}
		return files
	}
	before := readFiles()
	now = now.Add(2 * time.Hour)
	for i := 0; i < 3; i++ {
		status, values := counters.SnapshotWithSpool()
		require.Equal(t, 1, status.PendingRecords)
		require.Zero(t, status.PendingLosses)
		require.Zero(t, status.AckedSequence)
		require.Zero(t, values.AcknowledgedBatches)
	}
	require.Equal(t, before, readFiles())
}

// A sequence-zero product is currently admitted by Stream.Send. Observation
// must preserve that behavior and classify the actual call without assuming a
// previous attempt merely because zero is the high-water mark's initial value.
func TestDeliveryFirstSequenceZeroProductIsNotAssumedRepeat(t *testing.T) {
	spool := deliverySpool(t, 0)
	counters, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	wire := &failingDeliverySend{}
	s := deliveryStream(t, spool, counters, wire)
	batch := &data.PacketBatch{HunterId: s.identity.SourceId, ProducerSessionId: s.identity.ProducerSessionId, CaptureEpoch: s.identity.CaptureEpoch, Packets: []*data.CapturedPacket{{Data: []byte{1}}}}
	require.Error(t, s.Send(batch))
	_, values := counters.SnapshotWithSpool()
	require.EqualValues(t, 1, values.BatchSendAttempts)
	require.EqualValues(t, 1, values.PacketProductSendAttempts)
	require.Zero(t, values.RepeatBatchSendAttempts)
	require.Zero(t, values.RepeatPacketProductSendAttempts)
	require.Zero(t, values.UnclassifiedBatchSendAttempts)
	require.Error(t, s.Send(batch))
	_, values = counters.SnapshotWithSpool()
	require.EqualValues(t, 2, values.BatchSendAttempts)
	require.EqualValues(t, 1, values.RepeatBatchSendAttempts)
	require.EqualValues(t, 1, values.RepeatPacketProductSendAttempts)
	batch.Sequence = 1
	require.Error(t, s.Send(batch))
	_, values = counters.SnapshotWithSpool()
	require.EqualValues(t, 3, values.BatchSendAttempts)
	require.EqualValues(t, 1, values.RepeatBatchSendAttempts)
	require.Zero(t, values.UnclassifiedBatchSendAttempts)
	require.Equal(t, 3, wire.calls)
}

func TestDeliveryAttemptRotationResetsOnlySequenceClassification(t *testing.T) {
	spool := deliverySpool(t, 8)
	counters, err := NewDeliveryCounters(spool)
	require.NoError(t, err)
	counters.batchAttempt(9, 2)
	counters.batchAttempt(9, 2)
	_, before := counters.SnapshotWithSpool()
	prior := spool.Identity()
	require.ErrorContains(t, counters.ResetAttemptFrontierAfterRotation(prior), "fresh producer session")
	require.NoError(t, spool.RotateCaptureEpoch(t.Context(), "pass-two"))
	require.NoError(t, counters.ResetAttemptFrontierAfterRotation(prior))
	require.ErrorContains(t, counters.ResetAttemptFrontierAfterRotation(prior), "frontier identity changed")
	_, unchanged := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(before, unchanged), "rotation does not reset cumulative counters or collector epoch")
	counters.batchAttempt(1, 3)
	_, first := counters.SnapshotWithSpool()
	require.Equal(t, before.Epoch, first.Epoch)
	require.EqualValues(t, 3, first.BatchSendAttempts)
	require.EqualValues(t, 7, first.PacketProductSendAttempts)
	require.EqualValues(t, 1, first.RepeatBatchSendAttempts)
	require.Zero(t, first.UnclassifiedBatchSendAttempts, "first sequence of a fresh identity is not an old-identity regression")
	counters.batchAttempt(1, 3)
	_, repeated := counters.SnapshotWithSpool()
	require.EqualValues(t, 2, repeated.RepeatBatchSendAttempts)
	require.EqualValues(t, 5, repeated.RepeatPacketProductSendAttempts)
	require.NotEqual(t, prior.CaptureEpoch, spool.Identity().CaptureEpoch)
}
