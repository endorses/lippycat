package eventspool

import (
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestIndependentLossOffersNeverAuthorizeOrdinaryRetirement(t *testing.T) {
	for _, checkpoint := range []uint64{1, 128} {
		config := Config{Directory: t.TempDir(), CheckpointEvery: checkpoint}
		s, err := Open(config)
		require.NoError(t, err)
		payload := batch("hunter", "session", 1, 1, 1)
		carrier := batch("hunter", "session", 2, 0, 0)
		carrier.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "hunter", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 2, Last: 2}}}}}
		_, err = s.Enqueue(payload)
		require.NoError(t, err)
		_, err = s.Enqueue(carrier)
		require.NoError(t, err)
		payload, carrier = s.Batches()[0], s.Batches()[1]
		before := s.SnapshotMetrics()
		losses, scanned, err := s.LossBatchesAfter("hunter", "session", 0, 128)
		require.NoError(t, err)
		require.EqualValues(t, 2, scanned)
		require.Len(t, losses, 1)
		require.True(t, proto.Equal(carrier, losses[0]))
		require.EqualValues(t, 1, s.SnapshotMetrics().RetrievalClones-before.RetrievalClones, "ordinary payload must not be cloned/dequeued by the loss scan")
		retained, err := s.MarkLossOffered(carrier)
		require.NoError(t, err)
		require.True(t, retained)
		_, err = s.MarkLossOffered(payload)
		require.Error(t, err)
		changed := proto.Clone(carrier).(*eventsv1.ProtocolEventBatch)
		changed.Stats.Losses[0].Count++
		_, err = s.MarkLossOffered(changed)
		require.Error(t, err)
		require.NoError(t, s.Close())
		s, err = Open(config)
		require.NoError(t, err)
		offered, err := s.LossOfferedThrough("hunter", "session")
		require.NoError(t, err)
		require.EqualValues(t, 2, offered)
		ordinary, err := s.OfferedThrough("hunter", "session")
		require.NoError(t, err)
		require.Zero(t, ordinary)
		require.Error(t, s.AckOffered("hunter", "session", 2))
		all := s.Batches()
		require.Len(t, all, 2)
		require.True(t, proto.Equal(payload, all[0]))
		require.True(t, proto.Equal(carrier, all[1]))
		require.NoError(t, s.Close())
	}
}
