package packetspool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAdministrationRequiresInitializedSenderWithoutProvisioning(t *testing.T) {
	cfg := testConfig(t)
	cfg.Directory = filepath.Join(t.TempDir(), "missing")
	_, err := OpenForAdministration(cfg)
	require.Error(t, err)
	require.NoDirExists(t, cfg.Directory)
	cfg.Directory = t.TempDir()
	require.NoError(t, os.Chmod(cfg.Directory, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "foreign"), []byte("preserve"), 0600))
	_, err = OpenForAdministration(cfg)
	require.ErrorIs(t, err, ErrNotInitialized)
	entries, err := os.ReadDir(cfg.Directory)
	require.NoError(t, err)
	require.Len(t, entries, 1, "refusal cannot create a store or ownership sidecar")
}

func TestAdministrationPreservesIdentityAndDisablesAgeExpiry(t *testing.T) {
	cfg := testConfig(t)
	now := time.Unix(100, 0)
	cfg.Clock = func() time.Time { return now }
	cfg.MaxAge = time.Second
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	id := s.Identity()
	_, err = OpenForAdministration(cfg)
	require.Error(t, err)
	require.NoError(t, s.Close())
	now = now.Add(time.Hour)
	s, err = OpenForAdministration(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	require.Equal(t, id, s.Identity())
	require.Zero(t, s.config.MaxAge)
	require.NoError(t, s.MaintainRetention())
	require.Equal(t, 1, s.Status().PendingRecords)
}
