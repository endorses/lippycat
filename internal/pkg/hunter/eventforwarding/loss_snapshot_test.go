package eventforwarding

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func lossSnapshotFixture(t *testing.T, firstBatch uint64) (*Client, *Sink, *eventspool.Spool, string) {
	t.Helper()
	directory := t.TempDir()
	spool, err := eventspool.Open(eventspool.Config{Directory: directory, ElapsedClock: func() time.Time { return time.Unix(1, 0) }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	client, err := New(Config{SourceNodeID: "node", ProducerSessionID: "session"}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, firstBatch, 1)
	require.NoError(t, err)
	return client, sink, spool, directory
}

func pendingCountLoss(count uint64) *eventsv1.EventLoss {
	return &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: count, SourceNodeId: "node", ProducerSessionId: "session"}
}

func lossSnapshotFiles(t *testing.T, directory string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	require.NoError(t, filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		encoded, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[path] = sha256.Sum256(encoded)
		return nil
	}))
	return out
}

func TestSinkCountOnlyAndMixedLossesSurviveWithoutOrdinaryEvents(t *testing.T) {
	client, sink, spool, directory := lossSnapshotFixture(t, 1)
	sink.HandleDroppedLosses(pendingCountLoss(2))
	mixed := pendingCountLoss(5)
	mixed.EventSequenceRanges = []*eventsv1.SequenceRange{{First: 1, Last: 2}, {First: 2, Last: 3}}
	sink.HandleDroppedLosses(mixed)
	// Union coverage is three identities, leaving two unranged observations.
	snapshot := client.LossMetadataSnapshot()
	require.Equal(t, []eventspool.LossKindSnapshot{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, CountOnly: 4, ExactEvents: 3, RangeUnits: 1}}, snapshot.LocalPending)
	require.Empty(t, snapshot.Spool.Pending)
	require.Empty(t, spool.Batches(), "observation does not fabricate a carrier")
	require.NoError(t, sink.Flush(t.Context()))
	batches := spool.Batches()
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].Events)
	loss := batches[0].Stats.Losses[0]
	require.EqualValues(t, 7, loss.Count)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 3}}, loss.EventSequenceRanges)
	require.Empty(t, client.LossMetadataSnapshot().LocalPending)
	// Count-only loss remains unranged through durable normalization and restart.
	require.NoError(t, spool.Close())
	reopened, err := eventspool.Open(eventspool.Config{Directory: directory})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	require.Equal(t, snapshot.LocalPending, reopened.LossMetadataSnapshot().Retained)
}

func TestSinkSplitPreservesCountOnlyWithoutMovingFutureExactCoverage(t *testing.T) {
	loss := pendingCountLoss(5)
	loss.EventSequenceRanges = []*eventsv1.SequenceRange{{First: 10, Last: 12}}
	ready, future := splitPendingLosses([]*eventsv1.EventLoss{loss}, 5)
	require.Equal(t, []*eventsv1.EventLoss{pendingCountLoss(2)}, ready)
	require.Equal(t, []*eventsv1.EventLoss{{Kind: loss.Kind, Count: 3, SourceNodeId: "node", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 10, Last: 12}}}}, future)
}

func TestTerminalLossSnapshotIsPureWhilePausedDisconnectedAndClosed(t *testing.T) {
	client, sink, spool, directory := lossSnapshotFixture(t, ^uint64(0))
	sink.HandleDroppedLosses(pendingCountLoss(2))
	require.NoError(t, sink.Flush(t.Context())) // Last usable carrier, no ordinary event.
	loss := pendingCountLoss(1)
	loss.EventSequenceRanges = []*eventsv1.SequenceRange{{First: 3, Last: 3}}
	sink.HandleDroppedLosses(loss)
	for _, flow := range []data.FlowControl{data.FlowControl_FLOW_CONTINUE, data.FlowControl_FLOW_PAUSE} {
		client.flowControl.Store(int32(flow))
		before, metrics, files := client.LossMetadataSnapshot(), spool.SnapshotMetrics(), lossSnapshotFiles(t, directory)
		for range 5 {
			got := client.LossMetadataSnapshot()
			require.Equal(t, before, got)
			require.True(t, got.Terminal)
			require.True(t, got.BatchSequenceExhausted)
			require.EqualValues(t, 1, got.LocalPending[0].ExactEvents)
			require.EqualValues(t, 2, got.Spool.Retained[0].CountOnly)
		}
		require.Equal(t, metrics, spool.SnapshotMetrics())
		require.Equal(t, files, lossSnapshotFiles(t, directory))
		require.Equal(t, int32(flow), client.flowControl.Load())
	}
	require.ErrorIs(t, sink.Flush(context.Background()), errBatchSequenceExhausted)
	require.NoError(t, spool.Close())
	closed := client.LossMetadataSnapshot()
	require.True(t, closed.Spool.Status.Closed)
	require.True(t, closed.Terminal)
	require.EqualValues(t, 1, closed.LocalPending[0].ExactEvents)
	replacement, err := NewSink(client, 1, 1)
	require.ErrorContains(t, err, "already owns")
	require.Nil(t, replacement)
	require.Equal(t, closed, client.LossMetadataSnapshot(), "duplicate sink cannot hide the old owner's terminal pending losses")
}

func TestUnrepresentableCountOnlyLossRemainsBoundedTerminalAndUnserialized(t *testing.T) {
	client, sink, spool, _ := lossSnapshotFixture(t, 1)
	sink.HandleDroppedLosses(pendingCountLoss(^uint64(0)))
	sink.HandleDroppedLosses(pendingCountLoss(1))
	for range 100 {
		sink.HandleDroppedLosses(pendingCountLoss(1))
	}
	status := client.LossMetadataSnapshot()
	require.True(t, status.Terminal)
	require.True(t, status.Saturated)
	require.True(t, status.CountOnlyOverflow)
	require.LessOrEqual(t, status.LocalLossGroups, 2)
	require.Equal(t, ^uint64(0), status.LocalPending[0].CountOnly)
	require.ErrorIs(t, sink.Flush(t.Context()), errPendingLossCountOverflow)
	require.Empty(t, spool.Batches(), "a lower-bound observation cannot be serialized as exact loss accounting")
}
