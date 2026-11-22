package eventspool

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
)

func TestElapsedRecordAgeIsPassiveAndIndependentOfWallExpiry(t *testing.T) {
	wall, elapsed := time.Unix(100, 0), time.Unix(200, 0)
	s, err := Open(Config{Directory: t.TempDir(), MaxAge: time.Second, Clock: func() time.Time { return wall }, ElapsedClock: func() time.Time { return elapsed }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.True(t, s.Status().RetentionAvailable)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	result, err := s.Enqueue(batch("node", "session", 1, 1, 2))
	require.NoError(t, err)
	require.True(t, result.Stored)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.Zero(t, s.Status().OldestAge)
	metrics, files := s.SnapshotMetrics(), snapshotTestFiles(t, s.config.Directory)
	elapsed = elapsed.Add(3 * time.Second)
	for _, now := range []time.Time{wall.Add(-time.Hour), wall.Add(time.Hour)} {
		wall = now
		for range 3 {
			st := s.Status()
			require.Equal(t, 3*time.Second, st.OldestAge)
			require.Equal(t, OldestAgeKnown, st.OldestAgeState)
			require.Equal(t, st, s.LossMetadataSnapshot().Status)
			require.Equal(t, st, s.CompletionSnapshot().Status)
			require.Equal(t, 1, st.PendingRecords)
		}
	}
	require.Equal(t, metrics, s.SnapshotMetrics())
	require.Equal(t, files, snapshotTestFiles(t, s.config.Directory))
	elapsed = time.Unix(199, 0)
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	elapsed = time.Time{}
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	elapsed = time.Unix(205, 0)
	require.Equal(t, 5*time.Second, s.Status().OldestAge)
	require.NoError(t, s.Close())
	require.Equal(t, 5*time.Second, s.Status().OldestAge)
}

func TestElapsedRecordAgeRestoredUnknownUntilActualRetirement(t *testing.T) {
	elapsed := time.Unix(100, 0)
	cfg := Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return elapsed }}
	s, err := Open(cfg)
	require.NoError(t, err)
	_, err = s.Enqueue(batch("node", "session", 1, 1, 1))
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s, err = Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.Equal(t, OldestAgeRestoredUnknown, s.Status().OldestAgeState)
	elapsed = elapsed.Add(time.Second)
	_, err = s.Enqueue(batch("node", "session", 2, 2, 3))
	require.NoError(t, err)
	elapsed = elapsed.Add(5 * time.Second)
	require.Equal(t, OldestAgeRestoredUnknown, s.Status().OldestAgeState)
	require.NoError(t, s.MarkOffered("node", "session", 2))
	outcome, err := s.AckOfferedOutcome("node", "session", 1)
	require.NoError(t, err)
	require.Equal(t, AckOutcome{Committed: true, RetiredBatches: 1, RetiredEventProducts: 1}, outcome)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.Equal(t, 5*time.Second, s.Status().OldestAge)
	outcome, err = s.AckOfferedOutcome("node", "session", 2)
	require.NoError(t, err)
	require.Equal(t, AckOutcome{Committed: true, RetiredBatches: 1, RetiredEventProducts: 2}, outcome)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	outcome, err = s.AckOfferedOutcome("node", "session", 2)
	require.NoError(t, err)
	require.Equal(t, AckOutcome{}, outcome)
	// Unbatched loss metadata does not masquerade as a retained record age.
	_, err = s.RetainLosses([]*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "node", ProducerSessionId: "session"}})
	require.NoError(t, err)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	_, err = s.FlushPendingLosses("node", "session", 3, 1)
	require.NoError(t, err)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.NoError(t, s.MarkOffered("node", "session", 3))
	outcome, err = s.AckOfferedOutcome("node", "session", 3)
	require.NoError(t, err)
	require.Equal(t, AckOutcome{Committed: true, RetiredBatches: 1}, outcome, "loss observations are not event products")
}

func TestElapsedOriginFollowsCommittedEvictionAndRejectedAdmission(t *testing.T) {
	for _, policy := range []ExhaustionPolicy{DropOldest, DropNew} {
		t.Run(string(policy), func(t *testing.T) {
			wall, elapsed := time.Unix(100, 0), time.Unix(200, 0)
			s, err := Open(Config{Directory: t.TempDir(), MaxAge: time.Second, Policy: policy, Clock: func() time.Time { return wall }, ElapsedClock: func() time.Time { return elapsed }})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			_, err = s.Enqueue(batch("node", "session", 1, 1, 1))
			require.NoError(t, err)
			wall = wall.Add(2 * time.Second)
			elapsed = elapsed.Add(3 * time.Second)
			result, err := s.Enqueue(batch("node", "session", 2, 2, 2))
			require.NoError(t, err)
			if policy == DropOldest {
				require.True(t, result.Stored)
				require.Zero(t, s.Status().OldestAge)
			} else {
				require.False(t, result.Stored)
				require.Equal(t, 3*time.Second, s.Status().OldestAge)
			}
		})
	}
	// A broken injected elapsed source cannot turn unavailable age into known zero.
	s, err := Open(Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return time.Time{} }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	_, err = s.Enqueue(batch("node", "session", 1, 1, 1))
	require.NoError(t, err)
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	require.Equal(t, OldestAgeUnavailable, (&Spool{}).Status().OldestAgeState)
	require.False(t, (&Spool{}).Status().RetentionAvailable)
}

func TestAckOutcomeReportsCommittedRetirementDespitePhysicalCleanupFailure(t *testing.T) {
	now := time.Unix(100, 0)
	s, err := Open(Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return now }})
	require.NoError(t, err)
	t.Cleanup(func() { s.fs = defaultFS(); require.NoError(t, s.Close()) })
	for i := uint64(1); i <= 2; i++ {
		_, err = s.Enqueue(batch("node", "session", i, 2*i-1, 2*i))
		require.NoError(t, err)
	}
	require.NoError(t, s.MarkOffered("node", "session", 2))
	failing := defaultFS()
	failing.remove = func(path string) error {
		if filepath.Ext(path) == recordExtension {
			return errors.New("injected physical cleanup failure")
		}
		return os.Remove(path)
	}
	s.fs = failing
	outcome, err := s.AckOfferedOutcome("node", "session", 2)
	require.Error(t, err)
	require.Equal(t, AckOutcome{Committed: true, RetiredBatches: 2, RetiredEventProducts: 4}, outcome)
	st := s.Status()
	require.Zero(t, st.LogicalBytes)
	require.Positive(t, st.PhysicalBytes)
	require.Equal(t, OldestAgeEmpty, st.OldestAgeState)
	outcome, err = s.AckOfferedOutcome("node", "session", 2)
	require.NoError(t, err)
	require.Equal(t, AckOutcome{}, outcome)
	s.fs = defaultFS()
	require.NoError(t, s.Close())
}

func TestElapsedAgeUnavailableDuringFailedRecoveryAndConcurrentSnapshots(t *testing.T) {
	now := time.Unix(100, 0)
	s, err := Open(Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return now }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	_, err = s.Enqueue(batch("node", "session", 1, 1, 1))
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				st := s.Status()
				if st.OldestAgeState != OldestAgeKnown || st.OldestAge != 0 {
					t.Errorf("incoherent age: %+v", st)
				}
			}
		}()
	}
	wg.Wait()
	s.mu.Lock()
	s.diagnosticUnavailable = true
	s.mu.Unlock()
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	require.False(t, s.Status().RetentionAvailable)
}

func TestElapsedAgeAndACKOutcomeDistinguishUncertainPublicationFromCommittedMaintenance(t *testing.T) {
	for _, operation := range []string{"add", "ack"} {
		for _, failure := range []string{"journal", "large_checkpoint", "committed_checkpoint"} {
			t.Run(operation+"/"+failure, func(t *testing.T) {
				elapsed := time.Unix(200, 0)
				s, err := Open(Config{Directory: t.TempDir(), ElapsedClock: func() time.Time { return elapsed }, CheckpointEvery: 100})
				require.NoError(t, err)
				t.Cleanup(func() { s.fs = defaultFS(); require.NoError(t, s.Close()) })
				_, err = s.Enqueue(batch("node", "session", 1, 1, 1))
				require.NoError(t, err)
				require.NoError(t, s.MarkOffered("node", "session", 1))
				elapsed = elapsed.Add(4 * time.Second)
				fs := defaultFS()
				if failure == "journal" {
					base := fs.openFile
					fs.openFile = func(path string, flags int, mode os.FileMode) (spoolFile, error) {
						f, err := base(path, flags, mode)
						if err != nil {
							return nil, err
						}
						return &faultFile{spoolFile: f, sync: func() error { return errors.New("injected journal sync failure") }}, nil
					}
				} else {
					if failure == "large_checkpoint" {
						s.config.journalFrameLimit = 1
					} else {
						s.config.CheckpointEvery = 1
					}
					renamed := false
					base := fs.rename
					fs.rename = func(old, new string) error {
						err := base(old, new)
						if err == nil && filepath.Base(new) == manifestFileName {
							renamed = true
						}
						return err
					}
					fs.syncDir = func(path string) error {
						if renamed {
							return errors.New("injected manifest sync failure")
						}
						return syncDirectory(path)
					}
				}
				s.fs = fs
				if operation == "ack" {
					outcome, err := s.AckOfferedOutcome("node", "session", 1)
					require.ErrorIs(t, err, ErrDurabilityUncertain)
					if failure == "committed_checkpoint" {
						require.Equal(t, AckOutcome{Committed: true, RetiredBatches: 1, RetiredEventProducts: 1}, outcome)
					} else {
						require.Equal(t, AckOutcome{}, outcome)
					}
				} else {
					result, err := s.Enqueue(batch("node", "session", 2, 2, 2))
					require.ErrorIs(t, err, ErrDurabilityUncertain)
					// Existing addition semantics are retained. A large uncertain checkpoint
					// may expose a candidate set, but that does not qualify its age.
					if failure == "journal" {
						require.False(t, result.Stored)
					} else {
						require.True(t, result.Stored)
					}
				}
				st := s.Status()
				require.True(t, st.DurabilityUncertain)
				switch failure {
				case "large_checkpoint":
					require.False(t, st.RetentionAvailable)
					require.Equal(t, OldestAgeUnavailable, st.OldestAgeState)
					require.True(t, s.elapsedSetUncertain)
				case "journal":
					require.True(t, st.RetentionAvailable)
					require.Equal(t, OldestAgeKnown, st.OldestAgeState)
					require.Equal(t, 4*time.Second, st.OldestAge)
					require.Equal(t, 1, st.PendingRecords)
				case "committed_checkpoint":
					require.True(t, st.RetentionAvailable)
					require.False(t, s.elapsedSetUncertain)
					if operation == "ack" {
						require.Equal(t, OldestAgeEmpty, st.OldestAgeState)
					} else {
						require.Equal(t, OldestAgeKnown, st.OldestAgeState)
						require.Equal(t, 4*time.Second, st.OldestAge)
						require.True(t, s.records[1].elapsedOriginKnown)
					}
				}
				before := s.SnapshotMetrics()
				require.Equal(t, st, s.Status())
				require.Equal(t, before, s.SnapshotMetrics())
				s.fs = defaultFS()
				require.NoError(t, s.Recover())
				require.False(t, s.elapsedSetUncertain)
				require.True(t, s.Status().RetentionAvailable)
				if s.Status().PendingRecords == 0 {
					require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
				} else {
					require.Equal(t, OldestAgeRestoredUnknown, s.Status().OldestAgeState)
				}
			})
		}
	}
}
