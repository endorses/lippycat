package eventspool

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
)

func snapshotTestLoss(count, first, last uint64) *eventsv1.EventLoss {
	loss := &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, SourceNodeId: "node", ProducerSessionId: "session", Count: count}
	if first != 0 {
		loss.EventSequenceRanges = []*eventsv1.SequenceRange{{First: first, Last: last}}
	}
	return loss
}
func snapshotTestFiles(t *testing.T, directory string) map[string][32]byte {
	t.Helper()
	files := map[string][32]byte{}
	require.NoError(t, filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = sha256.Sum256(data)
		return nil
	}))
	return files
}
func TestLossMetadataSnapshotIsPureAndSeparatesUnbatchedFromRetained(t *testing.T) {
	now := time.Unix(100, 0)
	dir := t.TempDir()
	s, err := Open(Config{Directory: dir, MaxAge: time.Second, Clock: func() time.Time { return now }, pendingLossLimit: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	carrier := batch("node", "session", 1, 0, 0)
	carrier.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{snapshotTestLoss(3, 1, 2)}}
	_, err = s.Enqueue(carrier)
	require.NoError(t, err)
	require.NoError(t, s.MarkOffered("node", "session", 1))
	retained, err := s.MarkLossOffered(s.Batches()[0])
	require.NoError(t, err)
	require.True(t, retained)
	_, err = s.RetainLosses([]*eventsv1.EventLoss{snapshotTestLoss(5, 4, 5)})
	require.NoError(t, err)
	now = now.Add(time.Hour) // Observing must not expire idle records.
	metrics, files := s.SnapshotMetrics(), snapshotTestFiles(t, dir)
	ordinary, independent := s.offeredBatchSequence, s.lossOfferedBatchSequence
	snapshot := s.LossMetadataSnapshot()
	require.True(t, snapshot.Available)
	require.True(t, snapshot.IdentitySet)
	require.True(t, snapshot.Homogeneous)
	require.Equal(t, "node", snapshot.SourceNodeID)
	require.Equal(t, "session", snapshot.ProducerSessionID)
	require.EqualValues(t, 5, snapshot.LastEventSequence)
	require.EqualValues(t, 1, snapshot.LastBatchSequence)
	require.Equal(t, s.retiredBatchSequence, snapshot.RetiredBatchSequence)
	require.Equal(t, ordinary, snapshot.OfferedBatchSequence)
	require.Equal(t, independent, snapshot.LossOfferedBatchSequence)
	require.Equal(t, []LossKindSnapshot{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, CountOnly: 3, ExactEvents: 2, RangeUnits: 1}}, snapshot.Pending)
	require.Equal(t, []LossKindSnapshot{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, CountOnly: 1, ExactEvents: 2, RangeUnits: 1}}, snapshot.Retained)
	require.Equal(t, 1, snapshot.PendingMetadataUnits)
	require.Positive(t, snapshot.PendingMetadataBytes)
	require.True(t, snapshot.PendingMetadataCapacityFull)
	require.Equal(t, 1, snapshot.Status.PendingRecords)
	require.Equal(t, metrics, s.SnapshotMetrics())
	require.Equal(t, files, snapshotTestFiles(t, dir))
	require.Equal(t, ordinary, s.offeredBatchSequence)
	require.Equal(t, independent, s.lossOfferedBatchSequence)
	snapshot.Pending[0].CountOnly = 99
	require.EqualValues(t, 3, s.LossMetadataSnapshot().Pending[0].CountOnly)
	require.NoError(t, s.Close())
	closed := s.LossMetadataSnapshot()
	require.True(t, closed.Status.Closed)
	require.True(t, closed.Available)
	require.Equal(t, snapshot.LastEventSequence, closed.LastEventSequence)
	require.Equal(t, snapshot.LastBatchSequence, closed.LastBatchSequence)
	require.Equal(t, snapshot.RetiredBatchSequence, closed.RetiredBatchSequence)
	require.Equal(t, snapshot.OfferedBatchSequence, closed.OfferedBatchSequence)
	require.Equal(t, snapshot.LossOfferedBatchSequence, closed.LossOfferedBatchSequence)
	require.EqualValues(t, 3, closed.Pending[0].CountOnly)
}
func TestLossMetadataSnapshotRecoveryQualification(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(Config{Directory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	_, err = s.RetainLosses([]*eventsv1.EventLoss{snapshotTestLoss(2, 0, 0)})
	require.NoError(t, err)
	require.NoError(t, s.rotateCheckpoint())
	manifestPath := filepath.Join(dir, manifestFileName)
	original, err := os.ReadFile(manifestPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifestPath, []byte("invalid"), 0600))
	require.Error(t, s.Recover())
	unavailable := s.LossMetadataSnapshot()
	require.False(t, unavailable.Available)
	require.True(t, unavailable.Status.DurabilityUncertain)
	require.NoError(t, os.WriteFile(manifestPath, original, 0600))
	require.NoError(t, s.Recover())
	recovered := s.LossMetadataSnapshot()
	require.True(t, recovered.Available)
	require.False(t, recovered.Status.DurabilityUncertain)
	require.EqualValues(t, 2, recovered.Pending[0].CountOnly)
	s.uncertain = true
	s.checkpointRequired = true
	qualified := s.LossMetadataSnapshot()
	require.True(t, qualified.Available)
	require.True(t, qualified.Status.DurabilityUncertain)
	require.True(t, qualified.Status.CheckpointRequired)
	require.EqualValues(t, 2, qualified.Pending[0].CountOnly)
}
func TestLossMetadataSnapshotSaturatesCarrierObservations(t *testing.T) {
	s, err := Open(Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	for sequence := uint64(1); sequence <= 2; sequence++ {
		carrier := batch("node", "session", sequence, 0, 0)
		carrier.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{snapshotTestLoss(^uint64(0), 0, 0)}}
		_, err = s.Enqueue(carrier)
		require.NoError(t, err)
	}
	snapshot := s.LossMetadataSnapshot()
	require.True(t, snapshot.Saturated)
	require.True(t, snapshot.Retained[0].Saturated)
	require.Equal(t, ^uint64(0), snapshot.Retained[0].CountOnly)
	require.Empty(t, snapshot.Pending)
}

func TestLossMetadataSnapshotUsesPendingUnionWithoutInventingIdentity(t *testing.T) {
	s, err := Open(Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	empty := s.LossMetadataSnapshot()
	require.True(t, empty.Available)
	require.False(t, empty.IdentitySet)
	require.Empty(t, empty.SourceNodeID)
	require.Empty(t, empty.ProducerSessionID)
	_, err = s.RetainLosses([]*eventsv1.EventLoss{snapshotTestLoss(3, 4, 5), snapshotTestLoss(2, 5, 6)})
	require.NoError(t, err)
	snapshot := s.LossMetadataSnapshot()
	require.Equal(t, []LossKindSnapshot{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, CountOnly: 1, ExactEvents: 3, RangeUnits: 1}}, snapshot.Pending)
	require.Empty(t, snapshot.Retained)
}
