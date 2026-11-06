package events

import (
	"github.com/stretchr/testify/require"
	"math"
	"testing"
)

func TestPreparedProducerRotationPreservesIdentityUntilCommit(t *testing.T) {
	set, err := NewLiveProducerSet()
	require.NoError(t, err)
	first := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	rotation, err := set.PrepareRotation("node")
	require.NoError(t, err)
	require.Equal(t, first.ProducerSessionID, rotation.PreviousSessionID())
	second := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.Equal(t, first.ProducerSessionID, second.ProducerSessionID)
	require.EqualValues(t, 2, second.EventSequence)
	rotation.Abort()
	require.ErrorContains(t, rotation.Commit(), "consumed")
	third := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.Equal(t, first.ProducerSessionID, third.ProducerSessionID)
	require.EqualValues(t, 3, third.EventSequence)
	next, err := set.PrepareRotation("node")
	require.NoError(t, err)
	require.NoError(t, next.Commit())
	next.Abort()
	replacement := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.NotEqual(t, first.ProducerSessionID, replacement.ProducerSessionID)
	require.EqualValues(t, 1, replacement.EventSequence)
	require.ErrorContains(t, next.Commit(), "consumed")
}

func TestPreparedProducerRotationTracksLazyOldProducerAndRejectsStaleProposal(t *testing.T) {
	set, err := NewLiveProducerSet()
	require.NoError(t, err)
	rotation, err := set.PrepareRotation("node")
	require.NoError(t, err)
	old := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.Equal(t, old.ProducerSessionID, rotation.PreviousSessionID(), "old runtime flush may lazily assign after preparation")
	_, newSession, err := set.Rotate("node")
	require.NoError(t, err)
	require.ErrorContains(t, rotation.Commit(), "baseline changed")
	current := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.Equal(t, newSession, current.ProducerSessionID)
	require.NotEqual(t, old.ProducerSessionID, current.ProducerSessionID)
}

func TestProducerRotationGenerationExhaustionCannotReviveSession(t *testing.T) {
	set, err := NewLiveProducerSet()
	require.NoError(t, err)
	set.generation["node"] = math.MaxUint64 - 1
	old := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	final, err := set.PrepareRotation("node")
	require.NoError(t, err)
	require.NoError(t, final.Commit())
	current := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.NotEqual(t, old.ProducerSessionID, current.ProducerSessionID)
	_, err = set.PrepareRotation("node")
	require.ErrorContains(t, err, "exhausted")
	_, _, err = set.Rotate("node")
	require.ErrorContains(t, err, "exhausted")
	unchanged := set.Assign(NewDNSEvent(Envelope{NodeID: "node"})).Envelope()
	require.Equal(t, current.ProducerSessionID, unchanged.ProducerSessionID)
	require.EqualValues(t, 2, unchanged.EventSequence)
	require.Equal(t, uint64(math.MaxUint64), set.generation["node"])
}
