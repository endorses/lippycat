package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
)

func TestSIPPairObservationDeadlineBeforeLookupAndRefresh(t *testing.T) {
	clock := observationclock.NewReplay()
	first := time.Unix(-100, 0)
	clock.Advance(first)
	s, err := NewSIPSignatureWithLimit(2)
	require.NoError(t, err)
	s.SetObservationClock(clock)
	s.recordSIPIPPair("lookup", "proxy")
	s.recordSIPIPPair("refresh", "proxy")
	clock.Advance(first.Add(s.sipIPPairTTL - time.Nanosecond))
	require.True(t, s.isKnownSIPIPPair("proxy", "lookup"))
	require.Zero(t, s.SweepSIPIPPairs())

	deadline := first.Add(s.sipIPPairTTL)
	clock.Advance(deadline)
	require.False(t, s.isKnownSIPIPPair("lookup", "proxy"))
	s.recordSIPIPPair("refresh", "proxy")
	require.EqualValues(t, 2, s.SIPIPPairTelemetry().TTLEvictions)
	require.Zero(t, s.SIPIPPairTelemetry().CapEvictions)
	clock.Advance(first)
	require.False(t, s.isKnownSIPIPPair("lookup", "proxy"))
	require.True(t, s.isKnownSIPIPPair("refresh", "proxy"))
	clock.Advance(deadline.Add(s.sipIPPairTTL))
	require.Equal(t, 1, s.SweepSIPIPPairs())
	require.EqualValues(t, 3, s.SIPIPPairTelemetry().TTLEvictions)
}

func TestSIPPairFrozenClockCannotExpireFromMaintenance(t *testing.T) {
	clock := observationclock.NewReplay()
	first := time.Unix(100, 0)
	clock.Advance(first)
	s, err := NewSIPSignatureWithLimit(1)
	require.NoError(t, err)
	s.SetObservationClock(clock)
	s.recordSIPIPPair("caller", "proxy")
	for range 100 {
		require.Zero(t, s.SweepSIPIPPairs())
		require.True(t, s.isKnownSIPIPPair("caller", "proxy"))
	}
	require.Equal(t, first, clock.Now())
	clock.Advance(first.Add(s.sipIPPairTTL))
	require.Equal(t, 1, s.SweepSIPIPPairs())
	clock.Advance(first)
	require.False(t, s.isKnownSIPIPPair("caller", "proxy"))
}

func TestSIPPairLiveClockUsesInjectedNow(t *testing.T) {
	first := time.Now()
	current := first
	clock := observationclock.NewLive(func() time.Time { return current })
	s, err := NewSIPSignatureWithLimit(1)
	require.NoError(t, err)
	s.SetObservationClock(clock)
	s.recordSIPIPPair("caller", "proxy")
	current = first.Add(s.sipIPPairTTL)
	require.False(t, s.isKnownSIPIPPair("caller", "proxy"))
	current = first
	require.False(t, s.isKnownSIPIPPair("caller", "proxy"))
	require.Equal(t, first.Add(s.sipIPPairTTL), clock.Now())
}
