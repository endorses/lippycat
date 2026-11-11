package dns

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestCorrelationClockDomainsIsolateIdentityExpiryAndReset(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{MaxAge: time.Minute})
	replay := correlationFixture()
	replay.Domain, replay.ObservedAt, replay.TimestampKnown = clockdomain.Replay, time.Time{}, true
	live := replay
	live.Domain, live.ObservedAt = clockdomain.Live, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	c.Observe(replay)
	c.Observe(live)
	require.Equal(t, 2, c.Stats().Pending)
	c.Advance(live.ObservedAt.Add(time.Minute))
	require.Equal(t, 1, c.Stats().Pending)
	result := c.Observe(correlationResponse(replay, time.Second))
	require.True(t, result.Correlated)
	require.Equal(t, time.Second, result.RTT)
	c.ResetDomain(clockdomain.Live)
	require.Equal(t, 1, c.Stats().Entries)
	c.AdvanceDomain(clockdomain.Replay, time.Time{}.Add(time.Minute))
	require.Zero(t, c.Stats().Entries)
	require.Zero(t, c.Stats().Bytes)
}

func TestCorrelationDomainsShareCapacityButNotQuarantineOrUnclockedTaint(t *testing.T) {
	c := testCorrelator(t, CorrelationConfig{MaxPending: 1, MaxAge: time.Minute})
	replay := correlationFixture()
	replay.Domain = clockdomain.Replay
	live := replay
	live.Domain = clockdomain.Live
	c.Observe(replay)
	c.Observe(live)
	require.EqualValues(t, 1, c.Stats().CapacityRefused)
	require.Equal(t, 1, c.Stats().Entries)
	c.ResetDomain(clockdomain.Replay)
	c.Observe(replay)
	require.Equal(t, 1, c.Stats().Pending, "Live capacity quarantine does not quarantine Replay")
	c.ObserveUnclocked(live)
	require.True(t, c.Observe(correlationResponse(replay, time.Second)).Correlated, "Live missing time does not taint Replay")
	c.Reset()
	require.Zero(t, c.Stats().Bytes)
	require.False(t, c.clock(clockdomain.Replay).watermarkKnown)
	require.False(t, c.clock(clockdomain.Live).quarantineKnown)
}

func TestCorrelationDomainBytesAndGenerationRetirementStayAggregate(t *testing.T) {
	q := correlationFixture()
	q.Transport, q.Generation = 6, 9
	cost := correlationEntryBytes(q.Scope)
	c := testCorrelator(t, CorrelationConfig{MaxBytes: cost})
	c.Observe(q)
	replay := q
	replay.Domain = clockdomain.Replay
	c.Observe(replay)
	require.EqualValues(t, 1, c.Stats().CapacityRefused)
	require.Equal(t, cost, c.Stats().Bytes)
	c.Reset()
	c = testCorrelator(t, CorrelationConfig{})
	c.Observe(q)
	c.Observe(replay)
	c.ForgetGeneration(q.Generation)
	require.Equal(t, 1, c.Stats().Pending)
	require.True(t, c.Observe(correlationResponse(replay, time.Second)).Correlated)
	c.ForgetScopeGenerationDomain(clockdomain.Replay, replay.Scope, replay.Generation)
	require.Zero(t, c.Stats().Bytes)
	replay.Domain = clockdomain.Domain(2)
	c.Observe(replay)
	require.EqualValues(t, 1, c.Stats().Invalid)
	require.Zero(t, c.Stats().Entries)
}

func TestTunnelingClockDomainsIsolateDebounceEvidenceAndExpiry(t *testing.T) {
	cfg := clockedTunnelingConfig()
	cfg.MaxAge = time.Minute
	cfg.ExpireAtDeadline = true
	detector := NewTunnelingDetector(cfg)
	t.Cleanup(detector.Stop)
	detector.SetAlertConfig(AlertConfig{Threshold: 0.1, Debounce: time.Minute})
	replayAt := time.Time{}
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	replay := detector.AnalyzeScopedDomainAt(tunnelingObservation("example.test"), "edge", "192.0.2.1", replayAt, "same", clockdomain.Replay)
	live := detector.AnalyzeScopedAt(tunnelingObservation("example.test"), "edge", "192.0.2.2", liveAt, "same")
	require.NotNil(t, replay.Alert)
	require.NotNil(t, live.Alert)
	require.Equal(t, int64(1), live.Alert.Queries)
	require.Equal(t, []string{"192.0.2.2"}, live.Alert.SrcIPs)
	detector.Expire(liveAt.Add(time.Minute))
	require.Equal(t, 1, detector.Stats().Domains)
	suppressed := detector.AnalyzeScopedDomainAt(tunnelingObservation("example.test"), "edge", "", replayAt.Add(time.Second), "same", clockdomain.Replay)
	require.True(t, suppressed.Suppressed)
	detector.ResetDomain(clockdomain.Live)
	require.Equal(t, 1, detector.Stats().Domains)
	detector.ExpireDomain(clockdomain.Replay, replayAt.Add(time.Minute+time.Second))
	require.Zero(t, detector.Stats().Domains)
	require.Zero(t, detector.Stats().SourceIPs)
	require.Empty(t, detector.lastAlerted)
}

func TestTunnelingCapacityEvictionUsesClockIndependentOrder(t *testing.T) {
	cfg := clockedTunnelingConfig()
	cfg.MaxDomains = 2
	detector := NewTunnelingDetector(cfg)
	t.Cleanup(detector.Stop)
	// A newer wall-date Live entry was touched first and must be evicted before
	// Replay despite Replay's much earlier physical capture date.
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	detector.AnalyzeAt(tunnelingObservation("live.test"), "", "", liveAt)
	detector.AnalyzeScopedDomainAt(tunnelingObservation("replay.test"), "", "", time.Time{}, "", clockdomain.Replay)
	detector.AnalyzeAt(tunnelingObservation("new.test"), "", "", liveAt.Add(time.Second))
	require.Equal(t, 2, detector.Stats().Domains)
	require.NotContains(t, detector.domainStats, tunnelingDomainKey{domain: "live.test"})
	require.Contains(t, detector.domainStats, tunnelingDomainKey{clockDomain: clockdomain.Replay, domain: "replay.test"})
	detector.touch = math.MaxUint64
	detector.AnalyzeScopedDomainAt(tunnelingObservation("replay.test"), "", "", time.Time{}.Add(time.Second), "", clockdomain.Replay)
	require.Less(t, detector.touch, uint64(math.MaxUint64), "ordinal exhaustion renumbers without wrapping")
	detector.ResetDomain(clockdomain.Replay)
	require.Equal(t, 1, detector.Stats().Domains)
	detector.Reset()
	require.Zero(t, detector.Stats().Domains)
	require.Zero(t, detector.Stats().TrackedSubdomains)
}
