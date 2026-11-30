//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func sparseLossCarrier(t *testing.T, sequence uint64) *eventsv1.ProtocolEventBatch {
	t.Helper()
	identity := ingressBatch(t, 1, 1)
	return &eventsv1.ProtocolEventBatch{SourceNodeId: identity.SourceNodeId, ProducerSessionId: identity.ProducerSessionId, BatchSequence: sequence, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: identity.SourceNodeId, ProducerSessionId: identity.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: sequence, Last: sequence}}}}}}
}
func sparseTestIngress(t *testing.T, profile, dir string, max int64) *eventIngress {
	t.Helper()
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: profile, WALDirectory: dir, WALMaxBytes: max})
	require.NoError(t, err)
	t.Cleanup(func() {
		i.stopRetry()
		if i.wal != nil {
			require.NoError(t, i.wal.close())
		}
	})
	return i
}
func putSparse(t *testing.T, i *eventIngress, b *eventsv1.ProtocolEventBatch) {
	t.Helper()
	payload, digest, err := eventloss.Encode(b)
	require.NoError(t, err)
	require.NoError(t, i.lossReceipts.admit(b, payload, digest[:], i.wal))
}

func TestSparseLossReceiptDoesNotAdvanceOrdinaryCustody(t *testing.T) {
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			i := sparseTestIngress(t, profile, t.TempDir(), 1<<20)
			b := sparseLossCarrier(t, 3)
			putSparse(t, i, b)
			putSparse(t, i, b)
			require.Len(t, i.lossReceipts.records, 1)
			require.Empty(t, i.sessions)
			require.Empty(t, i.delivered)
			if i.wal != nil {
				require.Zero(t, i.wal.size)
			}
			changed := proto.Clone(b).(*eventsv1.ProtocolEventBatch)
			changed.Stats.Losses[0].Kind = eventsv1.LossKind_LOSS_KIND_BUFFER
			payload, digest, err := eventloss.Encode(changed)
			require.NoError(t, err)
			require.ErrorContains(t, i.lossReceipts.admit(changed, payload, digest[:], i.wal), "different immutable bytes")
		})
	}
}

func TestSparseLossReceiptProjectsEventStageReasonsIndependently(t *testing.T) {
	i := sparseTestIngress(t, "memory_only", "", 1<<20)
	kinds := []eventsv1.LossKind{
		eventsv1.LossKind_LOSS_KIND_TRANSPORT,
		eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT,
		eventsv1.LossKind_LOSS_KIND_DISPATCH,
		eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION,
	}
	for index, kind := range kinds {
		carrier := sparseLossCarrier(t, uint64(index+1))
		carrier.Stats.Losses[0].Kind = kind
		putSparse(t, i, carrier)
		putSparse(t, i, carrier)
	}
	p := &Processor{eventIngress: i}
	status := p.eventLossReportStatus()
	require.EqualValues(t, len(kinds), status.GetUniqueReports())
	require.EqualValues(t, 1, status.GetTransportLosses())
	require.EqualValues(t, 1, status.GetUnsupportedKindLosses())
	require.EqualValues(t, 1, status.GetQueueLosses())
	require.EqualValues(t, 1, status.GetPolicyOmissionLosses())
	require.Zero(t, status.GetAnalysisLosses(), "producer analysis attempts do not manufacture receiver loss ranges")
	require.Empty(t, i.sessions)
	require.Empty(t, i.delivered)
	require.Zero(t, p.packetsReceived.Load())
}

func TestSparseLossReceiptsRecoverAndFenceOwnership(t *testing.T) {
	dir := t.TempDir()
	i := sparseTestIngress(t, "reliable", dir, 1<<20)
	b := sparseLossCarrier(t, 3)
	putSparse(t, i, b)
	competing, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir})
	require.Error(t, err)
	require.Nil(t, competing)
	require.NoError(t, i.wal.close())
	i.wal = nil
	recovered := sparseTestIngress(t, "reliable", dir, 1<<20)
	require.Len(t, recovered.lossReceipts.records, 1)
	require.Empty(t, recovered.sessions)
	putSparse(t, recovered, b)
	checkpoint, err := os.ReadFile(filepath.Join(dir, "processor-events.checkpoint"))
	require.NoError(t, err)
	var version struct {
		Version uint32 `json:"version"`
	}
	require.NoError(t, json.Unmarshal(checkpoint, &version))
	require.Equal(t, uint32(2), version.Version)
	require.NoError(t, recovered.wal.checkpoint(map[ingressSessionKey]ingressSession{}))
	require.NoError(t, recovered.wal.reset())
	require.Equal(t, uint32(2), recovered.wal.storageVersion)
}
func TestSparseLossReceiptOrdinaryReplayDeduplicates(t *testing.T) {
	i := sparseTestIngress(t, "reliable", t.TempDir(), 1<<20)
	first := ingressBatch(t, 1, 1)
	loss := sparseLossCarrier(t, 2)
	putSparse(t, i, loss)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	i.enqueueBatch = func([]events.Event) bool { return true }
	ctrl, err := i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, first)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ctrl.CumulativeAckSequence)
	ctrl, err = i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, loss)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ctrl.CumulativeAckSequence)
	putSparse(t, i, loss)
	require.Len(t, i.lossReceipts.records, 1)
	changed := proto.Clone(loss).(*eventsv1.ProtocolEventBatch)
	changed.Stats.Losses[0].Kind = eventsv1.LossKind_LOSS_KIND_BUFFER
	_, err = i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, changed)
	require.ErrorContains(t, err, "immutable loss carrier")
}
func TestSparseLossReceiptSharesWALBudgetAndPoisonsUncertainty(t *testing.T) {
	i := sparseTestIngress(t, "reliable", t.TempDir(), 1<<20)
	b := sparseLossCarrier(t, 3)
	i.lossReceipts.maxBytes = 8
	payload, digest, err := eventloss.Encode(b)
	require.NoError(t, err)
	require.ErrorContains(t, i.lossReceipts.admit(b, payload, digest[:], i.wal), "configured byte limit")
	require.Empty(t, i.lossReceipts.records)
	i.lossReceipts.maxBytes = 1 << 20
	i.lossReceipts.replace = func(string, []byte) (securestore.Outcome, error) {
		return securestore.Uncertain, errors.New("injected directory sync failure")
	}
	require.Error(t, i.lossReceipts.admit(b, payload, digest[:], i.wal))
	require.Empty(t, i.lossReceipts.records)
	i.lossReceipts.replace = i.lossReceipts.dir.Replace
	require.ErrorContains(t, i.lossReceipts.admit(b, payload, digest[:], i.wal), "restart required")
	ordinary := ingressBatch(t, 1, 1)
	_, err = i.admit(context.Background(), ingressKey(ordinary.SourceNodeId, ordinary.ProducerSessionId), &eventsv1.EventIngressOpen{SourceNodeId: ordinary.SourceNodeId, ProducerSessionId: ordinary.ProducerSessionId, SemanticProfileRevision: 1}, nil, ordinary)
	require.ErrorContains(t, err, "restart required before ordinary admission")
	require.Zero(t, i.wal.size)
}
func TestSparseLossReceiptChargesOrdinaryWAL(t *testing.T) {
	i := sparseTestIngress(t, "reliable", t.TempDir(), 1<<20)
	putSparse(t, i, sparseLossCarrier(t, 3))
	i.wal.maxBytes = i.wal.receiptBytes
	require.ErrorContains(t, i.wal.append(ingressBatch(t, 1, 1)), "byte limit")
	require.Zero(t, i.wal.size)
}

func TestSparseLossReceiptStatusSaturatesAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	i := sparseTestIngress(t, "reliable", dir, 1<<20)
	huge := sparseLossCarrier(t, 1)
	huge.Stats.Losses[0].Count = ^uint64(0)
	putSparse(t, i, huge)
	putSparse(t, i, sparseLossCarrier(t, 2))
	p := &Processor{eventIngress: i}
	before := p.eventLossReportStatus()
	require.Equal(t, ^uint64(0), before.TransportLosses)
	require.True(t, before.Saturated)
	require.Equal(t, uint64(2), before.UniqueReports)
	require.NoError(t, i.wal.close())
	i.wal = nil
	recovered := sparseTestIngress(t, "reliable", dir, 1<<20)
	after := (&Processor{eventIngress: recovered}).eventLossReportStatus()
	require.True(t, proto.Equal(before, after))
}
func TestSparseLossReceiptRejectsMissingCommittedSnapshot(t *testing.T) {
	dir := t.TempDir()
	i := sparseTestIngress(t, "reliable", dir, 1<<20)
	putSparse(t, i, sparseLossCarrier(t, 1))
	require.NoError(t, i.wal.close())
	i.wal = nil
	require.NoError(t, os.Remove(filepath.Join(dir, "loss-receipts", lossReceiptFile)))
	recovered, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir})
	require.Nil(t, recovered)
	require.ErrorContains(t, err, "snapshot is missing")
}
func TestSparseLossReceiptOrdinaryBeforeReportIsIdempotent(t *testing.T) {
	i := sparseTestIngress(t, "reliable", t.TempDir(), 1<<20)
	i.enqueueBatch = func([]events.Event) bool { return true }
	b := sparseLossCarrier(t, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	_, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	require.Len(t, i.lossReceipts.records, 1)
	putSparse(t, i, b)
	require.Len(t, i.lossReceipts.records, 1)
}

func TestSparseLossReceiptRejectsConflictingWALRecovery(t *testing.T) {
	dir := t.TempDir()
	i := sparseTestIngress(t, "reliable", dir, 1<<20)
	b := sparseLossCarrier(t, 1)
	putSparse(t, i, b)
	changed := proto.Clone(b).(*eventsv1.ProtocolEventBatch)
	changed.Stats.Losses[0].Kind = eventsv1.LossKind_LOSS_KIND_BUFFER
	require.NoError(t, i.wal.append(changed))
	require.NoError(t, i.wal.close())
	i.wal = nil
	recovered := sparseTestIngress(t, "reliable", dir, 1<<20)
	require.ErrorContains(t, recovered.recover(), "conflicts with immutable loss receipt")
}
