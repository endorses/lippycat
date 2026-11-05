package packetspool

import (
	"errors"
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestAckOutcomeCommittedCleanupFaultAndDuplicate(t *testing.T) {
	s := createSpool(t, testConfig(t))
	_, err := s.Enqueue(packet("record"))
	require.NoError(t, err)
	id := s.Identity()
	remove := s.fs.remove
	s.fs.remove = func(string) (securestore.Outcome, error) {
		return securestore.NotCommitted, errors.New("injected cleanup fault")
	}
	replacements := 0
	replace := s.fs.replace
	s.fs.replace = func(name string, encoded []byte) (securestore.Outcome, error) {
		replacements++
		return replace(name, encoded)
	}
	apply := func() (AckOutcome, error) {
		return s.AckWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 1)
	}
	outcome, err := apply()
	require.True(t, outcome.Advanced)
	require.ErrorIs(t, err, ErrCleanup)
	require.Equal(t, uint64(1), s.Status().AckedSequence)
	require.Zero(t, s.Status().PendingRecords)
	require.Equal(t, 1, replacements)
	outcome, err = apply()
	require.False(t, outcome.Advanced)
	require.ErrorIs(t, err, ErrCleanup)
	require.Equal(t, 1, replacements, "duplicate must not repeat checkpoint write")
	s.fs.remove = remove
	outcome, err = apply()
	require.NoError(t, err)
	require.False(t, outcome.Advanced, "successful cleanup is not new custody")
	require.Empty(t, s.orphans)
	require.Equal(t, 1, replacements)
}

func TestAckLossOutcomeExactCoverageAndNoop(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxRecords, cfg.Policy = 1, DropNew
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	_, err = s.Enqueue(packet("lost first"))
	require.NoError(t, err)
	first, err := s.PendingLosses()
	require.NoError(t, err)
	_, err = s.Enqueue(packet("lost later"))
	require.NoError(t, err)
	id := s.Identity()
	replacements := 0
	replace := s.fs.replace
	s.fs.replace = func(name string, encoded []byte) (securestore.Outcome, error) {
		replacements++
		return replace(name, encoded)
	}
	apply := func(snapshot LossCoverage) (AckOutcome, error) {
		return s.AckLossCoverageWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, snapshot)
	}
	outcome, err := apply(first)
	require.NoError(t, err)
	require.True(t, outcome.Advanced, "confirmation behind retained data is custody progress")
	require.Zero(t, s.Status().AckedSequence)
	require.Equal(t, 1, replacements)
	outcome, err = apply(first)
	require.NoError(t, err)
	require.False(t, outcome.Advanced)
	require.Equal(t, 1, replacements)
	ack(t, s, 1)
	require.Equal(t, uint64(2), s.Status().AckedSequence)
	outcome, err = apply(first)
	require.NoError(t, err)
	require.False(t, outcome.Advanced, "already retired exact coverage is a no-op")
	require.Equal(t, 2, replacements)
	remaining, err := s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []LossRange{{First: 3, Last: 3, Reason: "exhausted"}}, remaining.Ranges)
	outcome, err = apply(remaining)
	require.NoError(t, err)
	require.True(t, outcome.Advanced)
	require.Equal(t, uint64(3), s.Status().AckedSequence)
	require.Equal(t, 3, replacements)
	outcome, err = apply(LossCoverage{Version: remaining.Version})
	require.NoError(t, err)
	require.False(t, outcome.Advanced)
	require.Equal(t, 3, replacements)
}

func TestAckOutcomesFollowDurableCheckpointResult(t *testing.T) {
	for _, loss := range []bool{false, true} {
		for _, publication := range []securestore.Outcome{securestore.NotCommitted, securestore.Uncertain, securestore.Committed} {
			name := "batch"
			if loss {
				name = "loss"
			}
			t.Run(fmt.Sprintf("%s/%d", name, publication), func(t *testing.T) {
				cfg := testConfig(t)
				cfg.MaxRecords, cfg.Policy = 1, DropNew
				s := createSpool(t, cfg)
				_, err := s.Enqueue(packet("retained"))
				require.NoError(t, err)
				var coverage LossCoverage
				if loss {
					_, err = s.Enqueue(packet("lost"))
					require.NoError(t, err)
					coverage, err = s.PendingLosses()
					require.NoError(t, err)
				}
				before := cloneState(s.state)
				replace := s.fs.replace
				injected := errors.New("injected checkpoint outcome")
				s.fs.replace = func(name string, encoded []byte) (securestore.Outcome, error) {
					if publication == securestore.Committed {
						outcome, err := replace(name, encoded)
						return outcome, errors.Join(err, injected)
					}
					return publication, injected
				}
				id := s.Identity()
				var outcome AckOutcome
				if loss {
					outcome, err = s.AckLossCoverageWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, coverage)
				} else {
					outcome, err = s.AckWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 1)
				}
				require.ErrorIs(t, err, injected)
				require.Equal(t, publication == securestore.Committed, outcome.Advanced)
				if publication != securestore.Committed {
					require.Equal(t, before, s.state)
				}
				require.Equal(t, publication == securestore.Uncertain, s.Status().DurabilityUncertain)
			})
		}
	}
}

func TestAckOutcomeValidationPreservesExistingErrors(t *testing.T) {
	s := createSpool(t, testConfig(t))
	_, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	id := s.Identity()
	outcome, err := s.AckWithOutcome("wrong", id.SessionID, id.DestinationID, id.AckScope, 1)
	require.ErrorIs(t, err, ErrIdentity)
	require.False(t, outcome.Advanced)
	outcome, err = s.AckWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 2)
	require.ErrorIs(t, err, ErrReceipt)
	require.False(t, outcome.Advanced)
	outcome, err = s.AckLossCoverageWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, LossCoverage{Version: 1})
	require.ErrorIs(t, err, ErrReceipt)
	require.False(t, outcome.Advanced)
	require.NoError(t, s.Close())
	outcome, err = s.AckWithOutcome(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 1)
	require.ErrorIs(t, err, ErrClosed)
	require.False(t, outcome.Advanced)
}
