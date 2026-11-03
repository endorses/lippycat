package capture

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func guardedOfflineFile(t *testing.T) (string, *os.File, *offlineInputGuard) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(path, []byte("original-records"), 0600))
	before, err := os.Stat(path)
	require.NoError(t, err)
	file, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	guard, err := newOfflineInputGuard(path, before, file)
	require.NoError(t, err)
	return path, file, guard
}
func TestOfflineInputGuardStableAndBorrowedOwnership(t *testing.T) {
	_, file, guard := guardedOfflineFile(t)
	require.NoError(t, guard.Validate())
	data, err := io.ReadAll(file)
	require.NoError(t, err)
	require.Equal(t, "original-records", string(data))
	require.NoError(t, guard.Validate(), "reading and ordinary access-time changes do not alter source identity")
	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err, "guard must not take file-close ownership")
}
func TestOfflineInputGuardDetectsChangedNamedOrOpenedSource(t *testing.T) {
	for _, change := range []string{"replacement", "truncate", "grow", "same-size-write", "delete"} {
		t.Run(change, func(t *testing.T) {
			path, _, guard := guardedOfflineFile(t)
			switch change {
			case "replacement":
				replacement := path + ".replacement"
				require.NoError(t, os.WriteFile(replacement, []byte("original-records"), 0600))
				require.NoError(t, os.Chtimes(replacement, guard.original.ModTime(), guard.original.ModTime()))
				require.NoError(t, os.Rename(replacement, path))
			case "truncate":
				require.NoError(t, os.Truncate(path, 1))
			case "grow":
				require.NoError(t, os.Truncate(path, 64))
			case "same-size-write":
				require.NoError(t, os.WriteFile(path, []byte("modified-record"), 0600))
				at := guard.original.ModTime().Add(time.Second)
				require.NoError(t, os.Chtimes(path, at, at))
			case "delete":
				require.NoError(t, os.Remove(path))
			}
			err := guard.Validate()
			require.ErrorIs(t, err, offline.ErrSourceChanged)
			if change == "delete" {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}
func TestOfflineInputGuardRejectsStatOpenReplacementRace(t *testing.T) {
	path, _, guard := guardedOfflineFile(t)
	replacement := path + ".new"
	require.NoError(t, os.WriteFile(replacement, []byte("original-records"), 0600))
	require.NoError(t, os.Chtimes(replacement, guard.original.ModTime(), guard.original.ModTime()))
	require.NoError(t, os.Rename(replacement, path))
	opened, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, opened.Close()) }()
	next, err := newOfflineInputGuard(path, guard.original, opened)
	require.Nil(t, next)
	require.ErrorIs(t, err, offline.ErrSourceChanged)
	require.ErrorContains(t, err, "identity changed")
}
func TestOfflineInputGuardDetectsLateChangeAtEOF(t *testing.T) {
	path, file, guard := guardedOfflineFile(t)
	require.NoError(t, guard.Validate())
	_, err := io.ReadAll(file)
	require.NoError(t, err)
	require.NoError(t, guard.Validate())
	require.NoError(t, os.Truncate(path, 0))
	var b [1]byte
	_, err = file.Read(b[:])
	require.ErrorIs(t, err, io.EOF)
	require.ErrorIs(t, guard.Validate(), offline.ErrSourceChanged, "EOF does not authorize success after the last record's metadata check")
}
func TestOfflineInputGuardPreservesClosedDescriptorCause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(path, []byte("record"), 0600))
	before, err := os.Stat(path)
	require.NoError(t, err)
	file, err := os.Open(path)
	require.NoError(t, err)
	guard, err := newOfflineInputGuard(path, before, file)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.ErrorIs(t, guard.Validate(), os.ErrClosed)
	require.ErrorIs(t, guard.Validate(), offline.ErrSourceChanged)
	missing, err := newOfflineInputGuard(path, before, file)
	require.Nil(t, missing)
	require.ErrorIs(t, err, os.ErrClosed)
}
func TestOfflineInputGuardRejectsNonRegularAndMissingBaseline(t *testing.T) {
	directory := t.TempDir()
	before, err := os.Stat(directory)
	require.NoError(t, err)
	file, err := os.Open(directory)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	_, err = newOfflineInputGuard(directory, before, file)
	require.ErrorContains(t, err, "regular file")
	_, err = newOfflineInputGuard(directory, nil, file)
	require.Error(t, err)
	_, err = newOfflineInputGuard(directory, before, nil)
	require.Error(t, err)
}
