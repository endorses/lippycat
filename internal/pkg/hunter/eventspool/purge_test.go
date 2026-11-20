package eventspool

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func openPurgeFixture(t *testing.T) (*Spool, Config, SessionPolicy) {
	t.Helper()
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	return s, cfg, policy
}

func purgeRange(first, last uint64) *eventsv1.EventLoss {
	return &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: last - first + 1,
		SourceNodeId: "hunter", ProducerSessionId: "session",
		EventSequenceRanges: []*eventsv1.SequenceRange{{First: first, Last: last}}}
}

func TestPurgeForPolicyPreservesExactCoverageHighWatersAndReceipts(t *testing.T) {
	s, cfg, policy := openPurgeFixture(t)
	payload := batch("hunter", "session", 1, 3, 4)
	payload.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{purgeRange(1, 2)}}
	_, err := s.Enqueue(payload)
	require.NoError(t, err)
	carrier := batch("hunter", "session", 2, 0, 0)
	carrier.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{purgeRange(1, 2)}}
	_, err = s.Enqueue(carrier)
	require.NoError(t, err)
	_, err = s.RetainLosses([]*eventsv1.EventLoss{purgeRange(1, 2), purgeRange(5, 6), {
		Kind: eventsv1.LossKind_LOSS_KIND_BUFFER, Count: 3, SourceNodeId: "hunter", ProducerSessionId: "session",
	}})
	require.NoError(t, err)
	require.NoError(t, s.MarkOffered("hunter", "session", 1))
	retained, err := s.MarkLossOffered(s.Batches()[1])
	require.NoError(t, err)
	require.True(t, retained)
	before := s.CompletionSnapshot()
	victims := []string{s.records[0].path, s.records[1].path}
	require.NoError(t, s.PurgeForPolicy(policy, before.Status.DestinationAccess, before.LastBatchSequence))
	for _, path := range victims {
		require.NoFileExists(t, path)
	}
	after := s.CompletionSnapshot()
	require.Equal(t, policy.SourceNodeID, after.SourceNodeID)
	require.Equal(t, policy.ProducerSessionID, after.ProducerSessionID)
	require.Equal(t, before.LastEventSequence, after.LastEventSequence)
	require.Equal(t, before.LastBatchSequence, after.LastBatchSequence)
	require.Equal(t, before.LastBatchSequence, after.RetiredBatchSequence)
	require.Zero(t, after.Status.PendingRecords)
	require.Zero(t, after.Status.LogicalBytes)
	require.False(t, after.Status.DestinationAccessPending)
	require.Equal(t, destinationaccess.Blocked, after.Status.DestinationAccess.Mode)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, after.Status.DestinationAccess.Reason)
	require.EqualValues(t, 1, s.offeredBatchSequence)
	require.EqualValues(t, 2, s.lossOfferedBatchSequence)
	wantLosses, err := normalizeLossesChecked([]*eventsv1.EventLoss{purgeRange(1, 6), {
		Kind: eventsv1.LossKind_LOSS_KIND_BUFFER, Count: 3, SourceNodeId: "hunter", ProducerSessionId: "session",
	}})
	require.NoError(t, err)
	require.True(t, proto.Equal(&eventsv1.EventBatchStats{Losses: wantLosses}, &eventsv1.EventBatchStats{Losses: s.pendingLosses}), "repeated exact ranges in payload, carrier and pending metadata count only once")
	require.NoError(t, s.Close())
	reopened, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	require.Equal(t, after, reopened.CompletionSnapshot())
	gotPolicy, present := reopened.SessionPolicy()
	require.True(t, present)
	require.Equal(t, policy, gotPolicy)
	require.True(t, proto.Equal(&eventsv1.EventBatchStats{Losses: wantLosses}, &eventsv1.EventBatchStats{Losses: reopened.pendingLosses}))
	result, err := reopened.FlushPendingLosses("hunter", "session", 3, 4096)
	require.NoError(t, err)
	require.True(t, result.Stored)
	lossCarrier := reopened.Batches()[0]
	require.Empty(t, lossCarrier.Events)
	require.True(t, proto.Equal(&eventsv1.EventBatchStats{Losses: wantLosses}, lossCarrier.Stats))
	retained, err = reopened.MarkLossOffered(lossCarrier)
	require.NoError(t, err)
	require.True(t, retained)
	require.NoError(t, reopened.MarkOffered("hunter", "session", 3))
	require.NoError(t, reopened.AckOffered("hunter", "session", 3))
	require.Empty(t, reopened.Batches())
	require.False(t, reopened.HasPendingLosses())
	require.Equal(t, after.Status.DestinationAccess, reopened.Status().DestinationAccess)
	require.EqualValues(t, 6, reopened.CompletionSnapshot().LastEventSequence)
}

func TestPurgeForPolicyEmptyPurgeFencesDelayedEnable(t *testing.T) {
	s, _, policy := openPurgeFixture(t)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	prior := s.CompletionSnapshot()
	require.NoError(t, s.PurgeForPolicy(policy, prior.Status.DestinationAccess, prior.LastBatchSequence))
	after := s.CompletionSnapshot()
	require.NotEqual(t, prior.Status.DestinationAccess.Generation, after.Status.DestinationAccess.Generation)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, after.Status.DestinationAccess.Reason)
	require.Zero(t, after.LastBatchSequence)
	require.Zero(t, after.LastEventSequence)
	require.Zero(t, after.RetiredBatchSequence)
	require.Empty(t, s.pendingLosses)
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, prior.Status.DestinationAccess), destinationaccess.ErrStateChanged)
	require.ErrorIs(t, s.PurgeForPolicy(policy, prior.Status.DestinationAccess, 0), destinationaccess.ErrStateChanged)
}

func TestPurgeForPolicyComparesEveryOwnerFieldBeforeStorageFaults(t *testing.T) {
	s, cfg, policy := openPurgeFixture(t)
	defer func() { s.closed, s.uncertain, s.checkpointRequired, s.fs = false, false, false, defaultFS() }()
	_, err := s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	snap := s.CompletionSnapshot()
	mutations := []func(*SessionPolicy){
		func(p *SessionPolicy) { p.Version-- }, func(p *SessionPolicy) { p.DestinationID = "other" },
		func(p *SessionPolicy) { p.AuthoritySPKIFingerprint = strings.Repeat("cd", 32) },
		func(p *SessionPolicy) { p.SourceNodeID = "other" }, func(p *SessionPolicy) { p.ProducerSessionID = "other" },
		func(p *SessionPolicy) { p.DeliveryProfile = "memory_only" }, func(p *SessionPolicy) { p.IncludeHTTPHeaders = !p.IncludeHTTPHeaders },
		func(p *SessionPolicy) { p.SemanticRevision++ }, func(p *SessionPolicy) { p.AnalysisFingerprint = "other" },
	}
	before := snapshotSpoolFiles(t, cfg.Directory)
	fs := defaultFS()
	fs.openFile = func(string, int, os.FileMode) (spoolFile, error) {
		t.Fatal("stale purge attempted I/O")
		return nil, errors.New("unreachable")
	}
	s.fs = fs
	for _, fault := range []string{"closed", "uncertain", "checkpoint"} {
		s.closed, s.uncertain, s.checkpointRequired = fault == "closed", fault == "uncertain", fault == "checkpoint"
		for _, change := range mutations {
			wrong := policy
			change(&wrong)
			require.ErrorIs(t, s.PurgeForPolicy(wrong, snap.Status.DestinationAccess, snap.LastBatchSequence), destinationaccess.ErrStateChanged)
		}
		for _, change := range []func(*destinationaccess.State){
			func(a *destinationaccess.State) { a.Version++ }, func(a *destinationaccess.State) { a.Mode = destinationaccess.Enabled },
			func(a *destinationaccess.State) { a.Reason = destinationaccess.ReasonOperatorBlock }, func(a *destinationaccess.State) { a.Generation = strings.Repeat("0", 32) },
		} {
			wrong := snap.Status.DestinationAccess
			change(&wrong)
			require.ErrorIs(t, s.PurgeForPolicy(policy, wrong, snap.LastBatchSequence), destinationaccess.ErrStateChanged)
		}
		require.ErrorIs(t, s.PurgeForPolicy(policy, snap.Status.DestinationAccess, snap.LastBatchSequence+1), destinationaccess.ErrStateChanged)
		require.False(t, s.destinationBlockUncommitted)
		require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	}
}

func TestPurgeForPolicyRejectsMovedOrReplacedDirectory(t *testing.T) {
	for _, replacement := range []string{"missing", "directory", "symlink"} {
		t.Run(replacement, func(t *testing.T) {
			s, cfg, policy := openPurgeFixture(t)
			_, err := s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			snap := s.CompletionSnapshot()
			moved := cfg.Directory + ".moved"
			require.NoError(t, os.Rename(cfg.Directory, moved))
			t.Cleanup(func() { require.NoError(t, os.RemoveAll(moved)) })
			original := snapshotSpoolFiles(t, moved)
			switch replacement {
			case "directory":
				require.NoError(t, os.Mkdir(cfg.Directory, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "evidence"), []byte("replacement"), 0600))
			case "symlink":
				require.NoError(t, os.Symlink(moved, cfg.Directory))
			}
			err = s.PurgeForPolicy(policy, snap.Status.DestinationAccess, snap.LastBatchSequence)
			require.ErrorIs(t, err, ErrDurabilityUncertain)
			require.True(t, s.Status().DurabilityUncertain)
			require.Equal(t, original, snapshotSpoolFiles(t, moved))
			if replacement == "directory" {
				entries, err := os.ReadDir(cfg.Directory)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				require.Equal(t, "evidence", entries[0].Name())
			}
		})
	}
}

func TestPurgeForPolicyRejectsUnboundStorage(t *testing.T) {
	for _, bindLegacy := range []bool{false, true} {
		s, err := Open(Config{Directory: t.TempDir()})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s.Close()) })
		if bindLegacy {
			require.NoError(t, s.BindSessionPolicy(sessionPolicy("session", "reliable", false)))
		}
		require.ErrorIs(t, s.PurgeForPolicy(boundPolicy("session"), destinationaccess.Default(), 0), ErrDestinationBinding)
		require.False(t, s.destinationBlockRequested)
		require.False(t, s.destinationBlockUncommitted)
	}
}

func TestPurgeForPolicyEnforcesFinalNormalizedMetadataBounds(t *testing.T) {
	for _, limit := range []string{"units", "bytes", "normalized_union"} {
		t.Run(limit, func(t *testing.T) {
			s, cfg, policy := openPurgeFixture(t)
			for i, eventSequence := range []uint64{1, 3} {
				if limit == "normalized_union" {
					eventSequence = uint64(i + 1)
				}
				_, err := s.Enqueue(batch("hunter", "session", uint64(i+1), eventSequence, eventSequence))
				require.NoError(t, err)
			}
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
			before := snapshotSpoolFiles(t, cfg.Directory)
			snap := s.CompletionSnapshot()
			if limit == "bytes" {
				s.config.pendingLossBytesLimit = 1
			} else {
				s.config.pendingLossLimit = 1
			}
			err := s.PurgeForPolicy(policy, snap.Status.DestinationAccess, snap.LastBatchSequence)
			if limit == "normalized_union" {
				require.NoError(t, err)
				require.Len(t, s.pendingLosses, 1)
				require.EqualValues(t, 2, s.pendingLosses[0].Count)
				return
			}
			require.ErrorIs(t, err, ErrPendingLossCapacity)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			require.Len(t, s.Batches(), 2)
			require.Empty(t, s.pendingLosses)
			require.True(t, s.Status().DestinationAccessPending)
			require.Equal(t, snap.Status.DestinationAccess, s.Status().DestinationAccess)
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, snap.Status.DestinationAccess), destinationaccess.ErrStateChanged)
		})
	}
}

func TestPurgeForPolicyChecksCombinedLossAccounting(t *testing.T) {
	for _, conflict := range []string{"overflow", "cross_kind_overlap"} {
		t.Run(conflict, func(t *testing.T) {
			s, cfg, policy := openPurgeFixture(t)
			for seq := uint64(1); seq <= 2; seq++ {
				carrier := batch("hunter", "session", seq, 0, 0)
				loss := purgeRange(1, 1)
				if conflict == "overflow" {
					loss.EventSequenceRanges = nil
					if seq == 1 {
						loss.Count = ^uint64(0)
					}
				} else if seq == 2 {
					loss.Kind = eventsv1.LossKind_LOSS_KIND_BUFFER
				}
				carrier.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{loss}}
				_, err := s.Enqueue(carrier)
				require.NoError(t, err)
			}
			before := snapshotSpoolFiles(t, cfg.Directory)
			snap := s.CompletionSnapshot()
			err := s.PurgeForPolicy(policy, snap.Status.DestinationAccess, snap.LastBatchSequence)
			require.ErrorContains(t, err, "exact loss coverage")
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			require.Len(t, s.Batches(), 2)
			require.True(t, s.Status().DestinationAccessPending)
		})
	}
}

func TestPurgeForPolicyPublicationOutcomesPreserveCustody(t *testing.T) {
	for _, boundary := range []string{"journal_open", "partial_write", "journal_sync", "manifest_rename", "journal_directory_sync", "manifest_directory_sync", "record_cleanup", "journal_cleanup", "checkpoint_failure"} {
		t.Run(boundary, func(t *testing.T) {
			s, cfg, policy := openPurgeFixture(t)
			_, err := s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			upgrade := boundary == "manifest_rename" || boundary == "journal_directory_sync" || boundary == "manifest_directory_sync"
			if !upgrade {
				require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
			}
			snap := s.CompletionSnapshot()
			victim, journal := s.records[0].path, journalPath(cfg.Directory, s.generation)
			injected := errors.New("injected purge publication failure")
			fs := defaultFS()
			switch boundary {
			case "journal_open", "partial_write", "journal_sync":
				open := fs.openFile
				fs.openFile = func(path string, flags int, mode os.FileMode) (spoolFile, error) {
					if boundary == "journal_open" {
						return nil, injected
					}
					f, err := open(path, flags, mode)
					if err != nil {
						return nil, err
					}
					if boundary == "journal_sync" {
						return &faultFile{spoolFile: f, sync: func() error { return injected }}, nil
					}
					return &faultFile{spoolFile: f, write: func(payload []byte) (int, error) {
						n, err := f.Write(payload[:len(payload)/2])
						return n, errors.Join(io.ErrShortWrite, err)
					}}, nil
				}
			case "manifest_rename", "checkpoint_failure":
				if boundary == "checkpoint_failure" {
					s.config.CheckpointEvery = 1
				}
				rename := fs.rename
				fs.rename = func(from, to string) error {
					if filepath.Base(to) == manifestFileName {
						return injected
					}
					return rename(from, to)
				}
			case "journal_directory_sync", "manifest_directory_sync":
				syncs := 0
				fs.syncDir = func(path string) error {
					syncs++
					if syncs == 1 && boundary == "journal_directory_sync" || syncs == 2 && boundary == "manifest_directory_sync" {
						return injected
					}
					return syncDirectory(path)
				}
			case "record_cleanup", "journal_cleanup":
				if boundary == "journal_cleanup" {
					s.config.CheckpointEvery = 1
				}
				fs.remove = func(path string) error {
					if path == victim || boundary == "journal_cleanup" && path == journal {
						return injected
					}
					return os.Remove(path)
				}
			}
			s.fs = fs
			err = s.PurgeForPolicy(policy, snap.Status.DestinationAccess, snap.LastBatchSequence)
			require.Error(t, err)
			uncertain := boundary == "partial_write" || boundary == "journal_sync" || boundary == "journal_directory_sync" || boundary == "manifest_directory_sync"
			require.Equal(t, uncertain, s.Status().DurabilityUncertain)
			if uncertain {
				require.ErrorIs(t, err, ErrDurabilityUncertain)
			}
			committed := boundary == "record_cleanup" || boundary == "journal_cleanup" || boundary == "checkpoint_failure"
			require.Equal(t, !committed, s.Status().DestinationAccessPending)
			require.FileExists(t, victim, "uncertain or failed cleanup must preserve record evidence")
			if boundary == "record_cleanup" || boundary == "journal_cleanup" {
				var cleanup *CleanupError
				require.ErrorAs(t, err, &cleanup)
				require.ErrorIs(t, err, injected)
				require.Empty(t, s.Batches())
				require.NotEmpty(t, s.Status().CleanupError)
			}
			if boundary == "checkpoint_failure" {
				require.ErrorIs(t, err, ErrCheckpointRequired)
			}
			_, admitErr := s.Enqueue(batch("hunter", "session", 2, 3, 3))
			require.Error(t, admitErr)
			require.NoError(t, s.Close())
			reopened, err := Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reopened.Close()) })
			recoveredNew := committed || boundary == "journal_sync" || boundary == "manifest_directory_sync"
			if recoveredNew {
				require.Empty(t, reopened.Batches())
				require.Len(t, reopened.pendingLosses, 1)
				require.EqualValues(t, 2, reopened.pendingLosses[0].Count)
				require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 2}}, reopened.pendingLosses[0].EventSequenceRanges)
				require.Equal(t, destinationaccess.ReasonOperatorBlock, reopened.Status().DestinationAccess.Reason)
				require.NotEqual(t, snap.Status.DestinationAccess.Generation, reopened.Status().DestinationAccess.Generation)
				require.EqualValues(t, 1, reopened.CompletionSnapshot().RetiredBatchSequence)
				require.NoFileExists(t, victim)
			} else {
				require.Len(t, reopened.Batches(), 1)
				require.Empty(t, reopened.pendingLosses)
				require.Equal(t, snap.Status.DestinationAccess, reopened.Status().DestinationAccess)
			}
			require.Equal(t, snap.LastEventSequence, reopened.CompletionSnapshot().LastEventSequence)
			require.Equal(t, snap.LastBatchSequence, reopened.CompletionSnapshot().LastBatchSequence)
		})
	}
}
