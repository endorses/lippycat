package dns

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestTunnelingExpiredObservationCannotRecreateEvidence(t *testing.T) {
	for _, start := range []time.Time{time.Time{}, time.Date(1200, 1, 1, 0, 0, 0, 0, time.UTC), time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(start.String(), func(t *testing.T) {
			cfg := clockedTunnelingConfig()
			cfg.MaxAge = 10 * time.Second
			d := NewTunnelingDetector(cfg)
			t.Cleanup(d.Stop)
			d.SetAlertConfig(AlertConfig{Threshold: 0.1, Debounce: time.Minute})
			require.NotNil(t, d.AnalyzeAt(tunnelingObservation("example.test"), "hunter", "192.0.2.1", start).Alert)
			d.Expire(start.Add(cfg.MaxAge + time.Nanosecond))
			require.Zero(t, d.Stats().Domains)
			for range 2 {
				metadata := tunnelingObservation("example.test")
				metadata.TunnelingScore = 1
				decision := d.AnalyzeAt(metadata, "hunter", "192.0.2.2", start)
				require.True(t, decision.Stale)
				require.Nil(t, decision.Alert, "expired input cannot recreate a notice after debounce retirement")
				require.Zero(t, metadata.TunnelingScore)
				require.Positive(t, metadata.EntropyScore, "stateless entropy remains available")
				require.Zero(t, d.Stats().Domains)
				require.Zero(t, d.Stats().SourceIPs)
				require.Empty(t, d.lastAlerted)
			}
			// The existing detector contract expires strictly older evidence;
			// an observation exactly MaxAge behind the high-water remains valid.
			atBoundary := start.Add(time.Nanosecond)
			decision := d.AnalyzeAt(tunnelingObservation("example.test"), "hunter", "192.0.2.3", atBoundary)
			require.False(t, decision.Stale)
			require.NotNil(t, decision.Alert)
			require.Equal(t, atBoundary, decision.Alert.Timestamp)
			require.EqualValues(t, 1, decision.Alert.Queries)
			require.Equal(t, []string{"192.0.2.3"}, decision.Alert.SrcIPs)
		})
	}
}

func TestTunnelingExpiredInputCannotEvictFreshEvidence(t *testing.T) {
	cfg := clockedTunnelingConfig()
	cfg.MaxAge, cfg.MaxDomains = 10*time.Second, 1
	d := NewTunnelingDetector(cfg)
	t.Cleanup(d.Stop)
	d.SetAlertConfig(AlertConfig{Threshold: 0.1, Debounce: time.Minute})
	now := time.Unix(100, 0)
	require.NotNil(t, d.AnalyzeAt(tunnelingObservation("fresh.test"), "hunter", "192.0.2.1", now).Alert)
	before := d.Stats()
	decision := d.AnalyzeAt(tunnelingObservation("expired.test"), "hunter", "192.0.2.2", now.Add(-cfg.MaxAge-time.Nanosecond))
	require.True(t, decision.Stale)
	require.Nil(t, decision.Alert)
	require.Equal(t, before, d.Stats())
	require.Contains(t, d.domainStats, tunnelingDomainKey{domain: "fresh.test"})
	require.NotContains(t, d.domainStats, tunnelingDomainKey{domain: "expired.test"})
	// An old observation for the fresh key cannot alter evidence or debounce.
	d.AnalyzeAt(tunnelingObservation("fresh.test"), "hunter", "192.0.2.3", now.Add(-cfg.MaxAge-time.Nanosecond))
	stats := d.domainStats[tunnelingDomainKey{domain: "fresh.test"}]
	require.EqualValues(t, 1, stats.QueryCount)
	require.Equal(t, now, stats.LastSeen)
	require.Equal(t, map[string]struct{}{"192.0.2.1": {}}, d.srcIPs[tunnelingDomainKey{domain: "fresh.test"}])
}

func TestTunnelingStaleRefusalUsesConfiguredDeadline(t *testing.T) {
	for _, inclusive := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "inclusive"}[inclusive], func(t *testing.T) {
			cfg := clockedTunnelingConfig()
			cfg.MaxAge, cfg.ExpireAtDeadline = 10*time.Second, inclusive
			d := NewTunnelingDetector(cfg)
			t.Cleanup(d.Stop)
			d.SetAlertConfig(AlertConfig{Threshold: 0.1})
			start := time.Unix(100, 0)
			d.Expire(start.Add(cfg.MaxAge))
			decision := d.AnalyzeAt(tunnelingObservation("example.test"), "hunter", "192.0.2.1", start)
			require.Equal(t, inclusive, decision.Stale)
			if inclusive {
				require.Nil(t, decision.Alert)
				require.Zero(t, d.Stats().Domains)
			} else {
				require.NotNil(t, decision.Alert)
				require.Equal(t, 1, d.Stats().Domains)
			}
		})
	}
}

func TestTunnelingExpiredInputKeepsClockDomainsIndependent(t *testing.T) {
	cfg := clockedTunnelingConfig()
	cfg.MaxAge = 10 * time.Second
	d := NewTunnelingDetector(cfg)
	t.Cleanup(d.Stop)
	d.SetAlertConfig(AlertConfig{Threshold: 0.1})
	start := time.Unix(100, 0)
	d.ExpireDomain(clockdomain.Live, start.Add(cfg.MaxAge+time.Nanosecond))
	metadata := tunnelingObservation("example.test")
	require.Nil(t, d.AnalyzeScopedDomainAt(metadata, "hunter", "192.0.2.1", start, "scope", clockdomain.Live).Alert)
	require.Zero(t, d.Stats().Domains)
	require.NotNil(t, d.AnalyzeScopedDomainAt(tunnelingObservation("example.test"), "hunter", "192.0.2.1", start, "scope", clockdomain.Replay).Alert)
	require.Equal(t, 1, d.Stats().Domains)
}
