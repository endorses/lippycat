package eventspool

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestCompletionSnapshotSeparatesOfferedFromRetiredCustody(t *testing.T) {
	s, err := Open(Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return time.Unix(1, 0) }})
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	require.NoError(t, s.BindSessionPolicy(sessionPolicy("session", "reliable", false)))
	result, err := s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	require.True(t, result.Stored)
	snapshot := s.CompletionSnapshot()
	require.Equal(t, "hunter", snapshot.SourceNodeID)
	require.Equal(t, "session", snapshot.ProducerSessionID)
	require.EqualValues(t, 2, snapshot.LastEventSequence)
	require.EqualValues(t, 1, snapshot.LastBatchSequence)
	require.Zero(t, snapshot.RetiredBatchSequence)
	require.Equal(t, 1, snapshot.Status.PendingRecords)
	require.NoError(t, s.MarkOffered("hunter", "session", 1))
	require.Equal(t, snapshot, s.CompletionSnapshot(), "wire offer cannot settle custody")
	require.NoError(t, s.AckOffered("hunter", "session", 1))
	retired := s.CompletionSnapshot()
	require.Equal(t, snapshot.LastEventSequence, retired.LastEventSequence)
	require.Equal(t, snapshot.LastBatchSequence, retired.LastBatchSequence)
	require.EqualValues(t, 1, retired.RetiredBatchSequence)
	require.Zero(t, retired.Status.PendingRecords)
}
