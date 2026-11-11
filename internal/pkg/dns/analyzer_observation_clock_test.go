package dns

import (
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestAnalyzerReplayOwnsHighWaterDeadlineAndBoundary(t *testing.T) {
	clock := observationclock.NewReplay()
	a := NewAnalyzerWithObservationClock(true, clock)
	t.Cleanup(a.Stop)
	require.Nil(t, a.tunneling.cleanupTicker)
	start := time.Unix(100, 0)
	require.NotNil(t, a.ProcessPacket(analyzerBoundaryPacket("example.test", start)))
	require.EqualValues(t, 1, a.GetSuspiciousDomains(0, 10)[0].QueryCount)
	a.AdvanceObservation(start.Add(time.Hour - time.Nanosecond))
	require.Len(t, a.GetSuspiciousDomains(0, 10), 1)
	a.AdvanceObservation(start.Add(time.Hour))
	require.Empty(t, a.GetSuspiciousDomains(0, 10), "unrelated record expires at exact deadline")
	require.NotNil(t, a.ProcessPacket(analyzerBoundaryPacket("example.test", start.Add(time.Second))))
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount, "backward packet cannot revive previous evidence")
	require.Equal(t, start.Add(time.Hour), a.tunneling.domainStats[tunnelingDomainKey{domain: "example.test"}].LastSeen)
	a.AdvanceBoundary(start.Add(time.Minute))
	require.Nil(t, a.tunneling.cleanupTicker, "source boundary cannot create a replay wall janitor")
	require.Same(t, clock, a.clock)
	require.Empty(t, a.GetSuspiciousDomains(0, 10))
}

func TestAnalyzerLiveIgnoresPacketWallTimeAndSamplesOwnedNow(t *testing.T) {
	now := time.Unix(100, 0)
	clock := observationclock.NewLive(func() time.Time { return now })
	a := NewAnalyzerWithObservationClock(true, clock)
	t.Cleanup(a.Stop)
	require.NotNil(t, a.ProcessPacket(analyzerBoundaryPacket("example.test", now.Add(24*time.Hour))))
	require.Equal(t, now, a.tunneling.domainStats[tunnelingDomainKey{domain: "example.test"}].LastSeen)
	now = now.Add(time.Hour)
	a.AdvanceObservation(time.Unix(-1000, 0))
	require.Empty(t, a.GetSuspiciousDomains(0, 10))
	now = now.Add(-time.Hour)
	a.ProcessPacket(analyzerBoundaryPacket("example.test", time.Unix(-1000, 0)))
	require.Equal(t, time.Unix(3700, 0), a.tunneling.domainStats[tunnelingDomainKey{domain: "example.test"}].LastSeen, "local wall regression cannot regress retention time")
}
