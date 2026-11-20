package eventspool

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
)

func forbidPreflightMutations(t *testing.T, config Config) Config {
	t.Helper()
	fs := defaultFS()
	fail := func() error {
		t.Error("preflight attempted filesystem mutation")
		return errors.New("preflight mutation forbidden")
	}
	fs.createTemp = func(string, string) (spoolFile, error) { return nil, fail() }
	fs.openFile = func(string, int, os.FileMode) (spoolFile, error) { return nil, fail() }
	fs.rename = func(string, string) error { return fail() }
	fs.remove = func(string) error { return fail() }
	fs.syncDir = func(string) error { return fail() }
	config.fs = fs
	return config
}

func TestPreflightDestinationReturnsRecoveredBlockWithoutRepair(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	// Read-only inspection must also work while the real owner holds its lock.
	beforeOwned := snapshotSpoolFiles(t, cfg.Directory)
	ownedState, ownedPresent, err := PreflightDestination(forbidPreflightMutations(t, cfg))
	require.NoError(t, err)
	require.True(t, ownedPresent)
	require.Equal(t, s.Status().DestinationAccess, ownedState)
	require.Equal(t, beforeOwned, snapshotSpoolFiles(t, cfg.Directory))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	expected := s.Status().DestinationAccess
	journal := journalPath(cfg.Directory, s.generation)
	require.NoError(t, s.Close())
	f, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = f.Write([]byte{1, 2, 3})
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".orphan"), []byte("keep"), 0600))
	before := snapshotSpoolFiles(t, cfg.Directory)
	got, present, err := PreflightDestination(forbidPreflightMutations(t, cfg))
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, expected, got)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	for _, mismatch := range []string{"destination", "key", "unconfigured"} {
		t.Run(mismatch, func(t *testing.T) {
			wrong := cfg
			switch mismatch {
			case "destination":
				wrong.DestinationID = "receiver-b"
			case "key":
				wrong.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
			case "unconfigured":
				wrong.DestinationID = ""
				wrong.AuthoritySPKIFingerprint = ""
			}
			_, _, err := PreflightDestination(forbidPreflightMutations(t, wrong))
			require.ErrorIs(t, err, ErrDestinationBinding)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		})
	}
}

func TestPreflightDestinationRejectsMalformedAccessWithoutMutation(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, s.Close())
	path := filepath.Join(cfg.Directory, manifestFileName)
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	var metadata map[string]any
	require.NoError(t, json.Unmarshal(payload, &metadata))
	metadata["destination_access"].(map[string]any)["mode"] = "unknown"
	payload, err = json.Marshal(metadata)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, payload, 0600))
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, _, err = PreflightDestination(forbidPreflightMutations(t, cfg))
	require.Error(t, err)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
}

func TestPreflightDestinationLegacyAndDrainedPolicy(t *testing.T) {
	for _, retained := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "backlog"}[retained], func(t *testing.T) {
			cfg := Config{Directory: t.TempDir()}
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(sessionPolicy("session", "reliable", false)))
			if retained {
				_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
				require.NoError(t, err)
			}
			require.NoError(t, s.Close())
			// Reconstruct an actual historical record-only directory, not a damaged
			// current-format spool with a missing checkpoint and retained journal.
			for _, name := range []string{manifestFileName, journalFileName} {
				require.NoError(t, os.Remove(filepath.Join(cfg.Directory, name)))
			}
			before := snapshotSpoolFiles(t, cfg.Directory)
			expected := boundConfig(cfg.Directory)
			state, present, err := PreflightDestination(forbidPreflightMutations(t, expected))
			if retained {
				require.ErrorIs(t, err, ErrLegacyDestinationUnbound)
			} else {
				require.NoError(t, err)
				require.False(t, present)
				require.Equal(t, destinationaccess.Default(), state)
			}
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		})
	}
	// A policy alone still carries destination history after all records drain.
	cfg := boundConfig(t.TempDir())
	policy, err := json.Marshal(boundPolicy("session"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, policyFileName), policy, 0600))
	wrong := cfg
	wrong.DestinationID = "receiver-b"
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, _, err = PreflightDestination(forbidPreflightMutations(t, wrong))
	require.ErrorIs(t, err, ErrDestinationBinding)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	_, present, err := PreflightDestination(forbidPreflightMutations(t, cfg))
	require.NoError(t, err)
	require.False(t, present)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
}

func TestPreflightDestinationRefusesMissingSymlinkAndInvalidConfig(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	_, _, err := PreflightDestination(Config{Directory: missing})
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoDirExists(t, missing)
	target := t.TempDir()
	alias := filepath.Join(root, "alias")
	require.NoError(t, os.Symlink(target, alias))
	_, _, err = PreflightDestination(Config{Directory: alias})
	require.Error(t, err)
	require.Empty(t, snapshotSpoolFiles(t, target))
	for _, cfg := range []Config{{Directory: missing, MaxAge: -1}, {Directory: missing, Policy: "invalid"}, {Directory: missing, MaxRecordBytes: MaxRecordPayloadBytes + 1}, {Directory: missing, DestinationID: "receiver"}} {
		_, _, err := PreflightDestination(cfg)
		require.Error(t, err)
		require.NoDirExists(t, missing)
	}
}
