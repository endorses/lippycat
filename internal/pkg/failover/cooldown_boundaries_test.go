package failover

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMinimumConfiguredCooldownRemainsPositive(t *testing.T) {
	cfg, err := NormalizeConfig(Config{RetryInitial: time.Nanosecond, RetryMax: time.Nanosecond})
	require.NoError(t, err)
	s := NewSelector([]Endpoint{{Address: "a:1"}}, cfg)
	now := time.Unix(100, 0)
	s.Failed(0, now)
	_, index, wait := s.Next(now)
	require.Equal(t, -1, index, "an unavailable peer must cool down even at the smallest valid duration")
	require.Equal(t, time.Nanosecond, wait)
	_, index, wait = s.Next(now.Add(time.Nanosecond))
	require.Zero(t, index)
	require.Zero(t, wait)
}

func TestOtherEndpointSuccessPreservesCooldownAndChoosesEarliestDeadline(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ReconnectAttempts = 0
	cfg.RetryInitial, cfg.RetryMax = time.Second, time.Second
	s := NewSelector([]Endpoint{{Address: "a:1"}, {Address: "b:2"}, {Address: "c:3"}}, cfg)
	now := time.Unix(100, 0)
	s.Failed(0, now)
	aReady := s.ready[0]
	s.Connected(1)
	_, index, wait := s.Next(now.Add(time.Hour))
	require.Equal(t, 1, index, "a recovered primary cannot preempt a healthy backup")
	require.Zero(t, wait)
	require.Equal(t, aReady, s.ready[0], "successful b must not reset failed a's independent cooldown")
	s.Disconnected(1)
	s.Failed(2, now.Add(time.Second))
	s.Failed(1, now.Add(2*time.Second))
	_, index, wait = s.Next(now)
	require.Equal(t, -1, index)
	require.Equal(t, aReady.Sub(now), wait, "all-down wait ends at the earliest endpoint deadline, not the cursor's deadline")
	_, index, wait = s.Next(aReady)
	require.Zero(t, index)
	require.Zero(t, wait, "equality admits the earliest peer without extending its cooldown")
}

func TestLongFailureHistoryCannotWrapBackoff(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RetryInitial = time.Nanosecond
	cfg.RetryMax = time.Duration(math.MaxInt64)
	s := NewSelector([]Endpoint{{Address: "a:1"}}, cfg)
	// Exercise the integer boundary directly rather than looping through an
	// architecture-dependent number of failed connection attempts.
	s.failures[0] = math.MaxInt
	now := time.Unix(100, 0)
	for range 2 {
		s.Failed(0, now)
		_, index, wait := s.Next(now)
		require.Equal(t, -1, index)
		require.GreaterOrEqual(t, wait, cfg.RetryMax/2)
		require.LessOrEqual(t, wait, cfg.RetryMax)
	}
}
