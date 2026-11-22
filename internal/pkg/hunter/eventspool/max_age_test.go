package eventspool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOpenRejectsNegativeMaxAgeBeforeCreatingDirectory(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "absent", "spool")
	s, err := Open(Config{Directory: directory, MaxAge: -time.Nanosecond})
	require.Nil(t, s)
	require.EqualError(t, err, "open event spool: MaxAge must be non-negative")
	require.NotContains(t, err.Error(), directory)
	_, statErr := os.Stat(filepath.Dir(directory))
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestOpenRejectsNegativeMaxAgeBeforeExistingOwnershipAndRecovery(t *testing.T) {
	directory := t.TempDir()
	owner, err := Open(Config{Directory: directory, ElapsedClock: func() time.Time { return time.Unix(1, 0) }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	result, err := owner.Enqueue(batch("hunter", "session", 1, 1, 1))
	require.NoError(t, err)
	require.True(t, result.Stored)
	snapshot := func() map[string]string {
		entries, err := os.ReadDir(directory)
		require.NoError(t, err)
		files := make(map[string]string, len(entries))
		for _, entry := range entries {
			payload, err := os.ReadFile(filepath.Join(directory, entry.Name()))
			require.NoError(t, err)
			files[entry.Name()] = string(payload)
		}
		return files
	}
	before := snapshot()
	status := owner.Status()
	invalid, err := Open(Config{Directory: directory, MaxAge: -time.Hour})
	require.Nil(t, invalid)
	require.EqualError(t, err, "open event spool: MaxAge must be non-negative", "configuration rejection must precede the held ownership lock")
	require.Equal(t, before, snapshot(), "rejection must not recover, migrate or rewrite an existing spool")
	require.Equal(t, status, owner.Status())
	probe, err := Open(Config{Directory: directory})
	require.Nil(t, probe)
	require.ErrorContains(t, err, "directory is already owned")
}

func TestMaxAgePreservesUnlimitedAndExactDeadline(t *testing.T) {
	for _, policy := range []ExhaustionPolicy{DropOldest, DropNew} {
		for _, test := range []struct {
			name    string
			maxAge  time.Duration
			elapsed time.Duration
			expired bool
		}{
			{name: "zero unlimited", elapsed: 365 * 24 * time.Hour},
			{name: "exact deadline retained", maxAge: time.Second, elapsed: time.Second},
			{name: "after deadline expired", maxAge: time.Second, elapsed: time.Second + time.Nanosecond, expired: true},
		} {
			t.Run(string(policy)+"/"+test.name, func(t *testing.T) {
				now := time.Unix(1000, 0)
				s, err := Open(Config{Directory: t.TempDir(), Policy: policy, MaxAge: test.maxAge, Clock: func() time.Time { return now }})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, s.Close()) })
				first, err := s.Enqueue(batch("hunter", "session", 1, 1, 1))
				require.NoError(t, err)
				require.True(t, first.Stored)
				now = now.Add(test.elapsed)
				second, err := s.Enqueue(batch("hunter", "session", 2, 2, 2))
				require.NoError(t, err)
				if !test.expired {
					require.True(t, second.Stored)
					require.Empty(t, second.Losses)
					require.Len(t, s.Batches(), 2)
					return
				}
				require.Len(t, s.Batches(), 1)
				if policy == DropOldest {
					require.True(t, second.Stored)
					require.EqualValues(t, 2, s.Batches()[0].BatchSequence)
					require.Len(t, second.Losses, 1)
					require.EqualValues(t, 1, second.Losses[0].Count)
				} else {
					require.False(t, second.Stored)
					require.Equal(t, RejectionExhausted, second.Rejection)
					require.EqualValues(t, 1, s.Batches()[0].BatchSequence)
					require.True(t, s.HasPendingLosses())
				}
			})
		}
	}
}
