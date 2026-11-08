package observationclock

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReplayClockStartsWithoutWallTimeAndPreservesHighWater(t *testing.T) {
	clock := NewReplay()
	first := time.Date(1, 1, 1, 0, 0, 0, 0, time.FixedZone("before-zero", 3600))
	require.Equal(t, first, clock.Advance(first), "first capture can precede Go zero time")
	require.Equal(t, first, clock.Now())
	next := first.Add(time.Minute)
	require.Equal(t, next, clock.Advance(next))
	require.Equal(t, next, clock.Advance(first))
	require.Equal(t, next, clock.Now(), "reads cannot sample wall time")
}

func TestLiveClockUsesSuppliedCurrentTimeAndClampsRegression(t *testing.T) {
	current := time.Now()
	clock := NewLive(func() time.Time { return current })
	first := clock.Now()
	require.Equal(t, current, first)
	require.Equal(t, first, clock.Advance(first.Add(24*time.Hour)), "capture time cannot move live retention")
	current = first.Add(time.Second)
	require.Equal(t, current, clock.Now())
	current = first
	require.Equal(t, first.Add(time.Second), clock.Now())
}

func TestConcurrentReplayAdvanceHasOneHighWater(t *testing.T) {
	clock := NewReplay()
	first := time.Unix(-100, 0)
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() { defer wg.Done(); clock.Advance(first.Add(time.Duration(i) * time.Second)); clock.Now() }()
	}
	wg.Wait()
	require.Equal(t, first.Add(99*time.Second), clock.Now())
}
