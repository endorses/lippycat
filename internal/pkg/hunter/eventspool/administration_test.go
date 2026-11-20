package eventspool

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
)

func TestAdministrationRefusesMissingLegacyAndWrongIdentityWithoutRecovery(t *testing.T) {
	cfg := boundConfig(filepath.Join(t.TempDir(), "missing"))
	_, err := OpenForAdministration(cfg)
	require.Error(t, err)
	require.NoDirExists(t, cfg.Directory)

	for _, kind := range []string{"empty directory", "legacy", "wrong destination", "source validator"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			require.NoError(t, os.Chmod(cfg.Directory, 0700))
			if kind != "empty directory" {
				s, err := Open(cfg)
				require.NoError(t, err)
				if kind != "legacy" {
					require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
					_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
					require.NoError(t, err)
				}
				require.NoError(t, s.Close())
			}
			// Ordinary recovery would remove this artifact. Refusal must not.
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".manifest-preserve"), []byte("evidence"), 0600))
			before := snapshotSpoolFiles(t, cfg.Directory)
			if kind == "wrong destination" {
				cfg.DestinationID = "other"
			}
			validator := func(SessionPolicy) error { return nil }
			if kind == "source validator" {
				validator = func(SessionPolicy) error { return errors.New("source differs") }
			}
			_, err := OpenForAdministration(cfg, validator)
			require.Error(t, err)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		})
	}
}

func TestAdministrationOwnsExistingStoreAndUsesAnchoredPurge(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	require.NoError(t, os.Chmod(cfg.Directory, 0700))
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	_, err = OpenForAdministration(cfg)
	require.Error(t, err, "a running owner excludes administration")
	require.NoError(t, s.Close())
	cfg.MaxAge = time.Nanosecond
	s, err = OpenForAdministration(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	require.NotNil(t, s.administration)
	require.Zero(t, s.config.MaxAge)
	require.Len(t, s.Batches(), 1)
	policy, present := s.SessionPolicy()
	require.True(t, present)
	before := s.CompletionSnapshot()
	require.NoError(t, s.PurgeForPolicy(policy, before.Status.DestinationAccess, before.LastBatchSequence))
	require.Equal(t, destinationaccess.Blocked, s.Status().DestinationAccess.Mode)
	require.Zero(t, s.Status().PendingRecords)
	require.Positive(t, s.Status().PendingLosses)
	require.NoError(t, s.Close())
	s, err = OpenForAdministration(cfg)
	require.NoError(t, err)
	require.Zero(t, s.Status().PendingRecords)
	require.Positive(t, s.Status().PendingLosses)
}

func TestAdministrationDirectoryReplacementCannotMutateSuccessor(t *testing.T) {
	for _, replacement := range []string{"directory", "symlink"} {
		t.Run(replacement, func(t *testing.T) {
			cfg := boundConfig(filepath.Join(t.TempDir(), "owner"))
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			require.NoError(t, s.Close())
			s, err = OpenForAdministration(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, s.Close()) }()
			policy, _ := s.SessionPolicy()
			before := s.CompletionSnapshot()
			moved := cfg.Directory + "-moved"
			require.NoError(t, os.Rename(cfg.Directory, moved))
			if replacement == "symlink" {
				require.NoError(t, os.Symlink(moved, cfg.Directory))
			} else {
				require.NoError(t, os.Mkdir(cfg.Directory, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "successor"), []byte("untouched"), 0600))
			}
			original := snapshotSpoolFiles(t, moved)
			err = s.PurgeForPolicy(policy, before.Status.DestinationAccess, before.LastBatchSequence)
			require.ErrorIs(t, err, ErrDurabilityUncertain)
			require.Equal(t, original, snapshotSpoolFiles(t, moved))
			require.Equal(t, before.Status.PendingRecords, s.Status().PendingRecords)
			if replacement == "directory" {
				payload, err := os.ReadFile(filepath.Join(cfg.Directory, "successor"))
				require.NoError(t, err)
				require.Equal(t, "untouched", string(payload))
				entries, err := os.ReadDir(cfg.Directory)
				require.NoError(t, err)
				require.Len(t, entries, 1)
			}
		})
	}
}

func TestAdministrationRejectsHardlinkedJournalBeforeMutation(t *testing.T) {
	cfg := boundConfig(filepath.Join(t.TempDir(), "owner"))
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	journal := journalPath(cfg.Directory, s.generation)
	require.NoError(t, s.Close())
	outside := filepath.Join(t.TempDir(), "journal-link")
	require.NoError(t, os.Link(journal, outside))
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, err = OpenForAdministration(cfg)
	require.ErrorContains(t, err, "without hardlinks")
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	bytes, err := os.ReadFile(outside)
	require.NoError(t, err)
	require.Equal(t, before[filepath.Base(journal)], bytes)
}
