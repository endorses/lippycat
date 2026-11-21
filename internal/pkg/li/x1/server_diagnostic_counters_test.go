//go:build li

package x1

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li/x1/schema"
	"github.com/stretchr/testify/require"
)

func TestServerRevisionDiagnosticBoundaries(t *testing.T) {
	cases := []struct {
		name, version string
		selectValue   func(*revisionMetrics) *uint64
		rejected      bool
	}{
		{"exact", DefaultProtocolVersion, func(m *revisionMetrics) *uint64 { return &m.acceptedExact }, false},
		{"compatible", minimumProtocolVersion, func(m *revisionMetrics) *uint64 { return &m.acceptedCompatible }, false},
		{"absent", "", func(m *revisionMetrics) *uint64 { return &m.absent }, false},
		{"malformed", "broken", func(m *revisionMetrics) *uint64 { return &m.malformed }, true},
		{"unsupported", "v2.0.0", func(m *revisionMetrics) *uint64 { return &m.unsupported }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(ServerConfig{}, nil, nil)
			initial := s.RevisionStats()
			require.NotEmpty(t, initial.CounterEpoch)
			require.False(t, initial.CountersSaturated)
			value := tc.selectValue(&s.revisionMetrics)
			*value = math.MaxUint64 - 1
			req := &schema.X1RequestMessage{Version: tc.version}
			require.Equal(t, tc.rejected, s.validateProtocolVersion(req, "peer") != nil)
			require.Equal(t, uint64(math.MaxUint64), *value)
			require.False(t, s.RevisionStats().CountersSaturated)
			require.Equal(t, tc.rejected, s.validateProtocolVersion(req, "peer") != nil)
			require.Equal(t, uint64(math.MaxUint64), *value)
			require.True(t, s.RevisionStats().CountersSaturated)
			// Diagnostic overflow must not reject a valid request or alter log-key bounds.
			require.Nil(t, s.validateProtocolVersion(&schema.X1RequestMessage{Version: DefaultProtocolVersion}, "peer"))
			require.Equal(t, initial.CounterEpoch, s.RevisionStats().CounterEpoch)
			require.LessOrEqual(t, len(s.revisionLogs), s.config.RateLimiterMaxEntries)
			require.False(t, s.RateLimiterDiagnostics().CountersSaturated)
		})
	}
}

func TestServerLimiterDiagnosticBoundaries(t *testing.T) {
	s := NewServer(ServerConfig{RateLimiterMaxEntries: 1, RateLimiterTTL: time.Hour}, nil, nil)
	initial := s.RateLimiterDiagnostics()
	require.NotEmpty(t, initial.CounterEpoch)
	require.Zero(t, initial.Evictions)
	require.NotEqual(t, initial.CounterEpoch, s.RevisionStats().CounterEpoch)
	first := s.getRateLimiter("first")
	require.True(t, first.Allow())
	require.Same(t, first, s.getRateLimiter("first"))
	require.Zero(t, s.RateLimiterDiagnostics().Evictions)
	s.rateLimiterEvictions = math.MaxUint64 - 1
	require.True(t, s.getRateLimiter("second").Allow())
	exact := s.RateLimiterDiagnostics()
	require.Equal(t, uint64(math.MaxUint64), exact.Evictions)
	require.False(t, exact.CountersSaturated)
	require.Equal(t, 1, exact.Entries)
	// TTL eviction remains operative even when the diagnostic cannot increase.
	s.rateLimitersMu.Lock()
	s.rateLimiters["second"].lastSeen = time.Now().Add(-2 * time.Hour)
	s.rateLimitersMu.Unlock()
	require.True(t, s.getRateLimiter("third").Allow())
	saturated := s.RateLimiterDiagnostics()
	require.Equal(t, uint64(math.MaxUint64), saturated.Evictions)
	require.True(t, saturated.CountersSaturated)
	require.Equal(t, 1, saturated.Entries)
	entries, evictions := s.RateLimiterStats()
	require.Equal(t, saturated.Entries, entries)
	require.Equal(t, saturated.Evictions, evictions)
	require.Equal(t, initial.CounterEpoch, saturated.CounterEpoch)
	require.False(t, s.RevisionStats().CountersSaturated)
	// Snapshots do not expire or mutate retained cache entries.
	require.Equal(t, saturated, s.RateLimiterDiagnostics())
	require.NoError(t, s.Shutdown())
	require.Equal(t, saturated, s.RateLimiterDiagnostics())
	replacement := NewServer(ServerConfig{}, nil, nil)
	require.NotEqual(t, initial.CounterEpoch, replacement.RateLimiterDiagnostics().CounterEpoch)
	require.NotEqual(t, s.RevisionStats().CounterEpoch, replacement.RevisionStats().CounterEpoch)
}

func TestServerDiagnosticSnapshotsPassiveAndConcurrent(t *testing.T) {
	var absent *Server
	require.Equal(t, RevisionStats{}, absent.RevisionStats())
	require.Equal(t, RateLimiterDiagnostics{}, absent.RateLimiterDiagnostics())
	literal := &Server{}
	require.Empty(t, literal.RevisionStats().CounterEpoch)
	require.Empty(t, literal.RateLimiterDiagnostics().CounterEpoch)
	s := NewServer(ServerConfig{RateLimiterMaxEntries: 2}, nil, nil)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				s.validateProtocolVersion(&schema.X1RequestMessage{Version: DefaultProtocolVersion}, "peer")
				s.getRateLimiter("first")
				s.getRateLimiter("second")
				s.getRateLimiter("third")
				r := s.RevisionStats()
				if r.CounterEpoch == "" {
					t.Error("missing revision owner")
				}
				q := s.RateLimiterDiagnostics()
				if q.Entries > 2 {
					t.Error("cache exceeded configured bound")
				}
			}
		}()
	}
	wg.Wait()
	require.Equal(t, uint64(400), s.RevisionStats().AcceptedExact)
	require.False(t, s.RevisionStats().CountersSaturated)
	require.False(t, s.RateLimiterDiagnostics().CountersSaturated)
}
