package packetspool

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestStatusAgeDistinguishesEmptyKnownZeroAndRegressedClock(t *testing.T) {
	now := time.Now() // Keep the monotonic component through Add below.
	cfg := testConfig(t)
	cfg.Clock = func() time.Time { return now }
	s := createSpool(t, cfg)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	_, err := s.Enqueue(packet("original"))
	require.NoError(t, err)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.Zero(t, s.Status().OldestAge)
	origin := now
	now = origin.Add(3 * time.Second)
	require.Equal(t, 3*time.Second, s.Status().OldestAge)
	now = origin.Add(-time.Second)
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	require.Zero(t, s.Status().OldestAge)
	now = time.Time{}
	require.Equal(t, OldestAgeUnavailable, s.Status().OldestAgeState)
	now = origin.Add(4 * time.Second)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.Equal(t, 4*time.Second, s.Status().OldestAge)
	ack(t, s, 1)
	require.Empty(t, s.ageOrigins, "committed retirement releases timing metadata")
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
}

func TestStatusAgeUsesElapsedOriginWithoutAdvancingWallExpiry(t *testing.T) {
	wall := time.Unix(1000, 0)
	elapsed := time.Now()
	origin := elapsed
	cfg := testConfig(t)
	cfg.Clock = func() time.Time { return wall }
	cfg.MaxAge = time.Minute
	s := createSpool(t, cfg)
	s.ageClock = func() time.Time { return elapsed }
	_, err := s.Enqueue(packet("original"))
	require.NoError(t, err)
	before := cloneState(s.state)
	checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
	require.NoError(t, err)
	// These are independent clock readings: elapsed retains its real monotonic
	// component, while retention's injected wall reading steps in both directions.
	for _, wallStep := range []time.Duration{-time.Hour, time.Hour} {
		wall = time.Unix(1000, 0).Add(wallStep)
		elapsed = origin.Add(2 * time.Second)
		for i := 0; i < 3; i++ {
			status := s.Status()
			require.Equal(t, OldestAgeKnown, status.OldestAgeState)
			require.Equal(t, 2*time.Second, status.OldestAge)
			require.Equal(t, 1, status.PendingRecords)
			require.Zero(t, status.PendingLosses)
		}
		require.Equal(t, before, s.state, "status cannot expire or commit custody")
		after, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
		require.NoError(t, err)
		require.Equal(t, checkpoint, after)
		require.Equal(t, origin, s.ageOrigins[1])
	}
	// Existing wall-based expiry remains effective at an explicit owner operation.
	_, err = s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	require.Equal(t, 1, s.Status().PendingLosses)
	require.Empty(t, s.ageOrigins)
}

func TestStatusAgeRecoveredHeadIsUnknownUntilItsCommittedRetirement(t *testing.T) {
	now := time.Now()
	cfg := testConfig(t)
	cfg.Clock = func() time.Time { return now }
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("restored"))
	require.NoError(t, err)
	require.NoError(t, s.Close())
	now = now.Add(time.Hour)
	s, err = Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.Equal(t, OldestAgeRestoredUnknown, s.Status().OldestAgeState)
	require.Zero(t, s.Status().OldestAge)
	_, err = s.Enqueue(packet("fresh"))
	require.NoError(t, err)
	require.Equal(t, OldestAgeRestoredUnknown, s.Status().OldestAgeState)
	now = now.Add(5 * time.Second)
	ack(t, s, 1)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
	require.Equal(t, 5*time.Second, s.Status().OldestAge)
	ack(t, s, 2)
	require.Equal(t, OldestAgeEmpty, s.Status().OldestAgeState)
	require.Empty(t, s.ageOrigins)
}

func TestStatusAgeUncertainCommitPreservesLastKnownOwnerAndOrigin(t *testing.T) {
	now := time.Now()
	cfg := testConfig(t)
	cfg.MaxRecords = 1
	cfg.Clock = func() time.Time { return now }
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("last known"))
	require.NoError(t, err)
	before := cloneState(s.state)
	origin := s.ageOrigins[1]
	now = now.Add(time.Second)
	s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
		return securestore.Uncertain, errors.New("injected uncertain checkpoint")
	}
	_, err = s.Enqueue(packet("uncommitted replacement"))
	require.ErrorIs(t, err, ErrUncertain)
	for i := 0; i < 3; i++ {
		status := s.Status()
		require.True(t, status.DurabilityUncertain)
		require.Equal(t, uint64(1), status.LastSequence)
		require.Equal(t, 1, status.PendingRecords)
		require.Zero(t, status.PendingLosses)
		require.Equal(t, OldestAgeKnown, status.OldestAgeState)
		require.Equal(t, time.Second, status.OldestAge)
		require.Equal(t, before, s.state)
		require.Equal(t, map[uint64]time.Time{1: origin}, s.ageOrigins)
	}
	require.NoError(t, s.Close())
	require.True(t, s.Status().Closed)
	require.True(t, s.Status().DurabilityUncertain)
	require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
}

func TestStatusAgeOriginsFollowCommittedCapacityEviction(t *testing.T) {
	now := time.Now()
	cfg := testConfig(t)
	cfg.MaxRecords = 1
	cfg.Clock = func() time.Time { return now }
	s := createSpool(t, cfg)
	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		result, err := s.Enqueue(packet("bounded owner"))
		require.NoError(t, err)
		require.True(t, result.Stored)
		require.Equal(t, map[uint64]time.Time{result.Sequence: now}, s.ageOrigins)
		require.Equal(t, OldestAgeKnown, s.Status().OldestAgeState)
		require.Zero(t, s.Status().OldestAge)
	}
}
