package pacing

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type zeroOriginClock struct{ now time.Time }

func (c *zeroOriginClock) Now() time.Time             { return c.now }
func (*zeroOriginClock) NewTimer(time.Duration) Timer { panic("limiter must not create timers") }

func TestAdmissionAtZeroOriginHasFullDeadline(t *testing.T) {
	clock := &zeroOriginClock{}
	const interval = 100 * time.Millisecond
	limiter := New(clock, interval)
	require.Zero(t, limiter.Remaining(), "no admission means no deadline")
	limiter.Admit()
	require.Equal(t, interval, limiter.Remaining(), "a valid zero-origin admission must consume the interval")
	require.Equal(t, interval, limiter.Remaining(), "same-instant checks must not authorize another admission")
	clock.now = clock.now.Add(interval - time.Nanosecond)
	require.Equal(t, time.Nanosecond, limiter.Remaining())
	clock.now = clock.now.Add(time.Nanosecond)
	require.Zero(t, limiter.Remaining(), "the exact deadline permits the next admission")
	limiter.Admit()
	require.Equal(t, interval, limiter.Remaining(), "the next admission starts a fresh deadline")
	clock.now = clock.now.Add(24 * time.Hour)
	require.Zero(t, limiter.Remaining(), "idle time leaves no stale admission credit")
}
