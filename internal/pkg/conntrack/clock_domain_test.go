package conntrack

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestClockDomainConnectionExpiryServiceAndEOF(t *testing.T) {
	tr, err := New(Config{MaxFlows: 2, IdleTimeout: time.Second, HalfOpenTimeout: time.Second})
	require.NoError(t, err)
	historical := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	live := time.Unix(1900000000, 0)
	for _, item := range []struct {
		domain clockdomain.Domain
		at     time.Time
	}{{clockdomain.Replay, historical}, {clockdomain.Live, live}} {
		_, err = tr.Observe(Observation{ClockDomain: item.domain, Envelope: testEnv(item.at, false), TimestampKnown: true, TCP: &TCPFlags{SYN: true}})
		require.NoError(t, err)
	}
	require.Equal(t, 2, tr.Stats().Depth)
	require.NoError(t, tr.SetServiceDomain(testEnv(historical, false), "smtp", clockdomain.Replay))
	require.NoError(t, tr.SetService(testEnv(live, false), "tls"))
	expired := tr.Expire(live.Add(time.Second))
	require.Len(t, expired, 1)
	require.Equal(t, "tls", expired[0].Service)
	require.Equal(t, 1, tr.Stats().Depth)
	require.Empty(t, tr.ExpireDomain(historical.Add(time.Second-time.Nanosecond), clockdomain.Replay))
	eof := tr.CloseDomain(clockdomain.Replay)
	require.Len(t, eof, 1)
	require.Equal(t, "smtp", eof[0].Service)
	require.Equal(t, historical, eof[0].Envelope().Timestamp)
	require.Empty(t, tr.Close())
	require.Zero(t, tr.Stats().Depth)
}

func TestClockDomainConnectionAggregateCapacity(t *testing.T) {
	tr, err := New(Config{MaxFlows: 1, IdleTimeout: time.Minute, HalfOpenTimeout: time.Minute})
	require.NoError(t, err)
	historical := time.Time{}
	live := time.Unix(1900000000, 0)
	_, err = tr.Observe(Observation{ClockDomain: clockdomain.Replay, Envelope: testEnv(historical, false), TimestampKnown: true})
	require.NoError(t, err)
	evicted, err := tr.Observe(Observation{ClockDomain: clockdomain.Live, Envelope: testEnv(live, false), TimestampKnown: true})
	require.NoError(t, err)
	require.Len(t, evicted, 1)
	require.Equal(t, historical, evicted[0].Envelope().Timestamp)
	require.Equal(t, 1, tr.Stats().Depth)
	require.EqualValues(t, 1, tr.Stats().Evictions)
	require.Empty(t, tr.CloseDomain(clockdomain.Replay))
	require.Len(t, tr.Close(), 1)
}

func TestClockDomainPressureUsesLogicalRecencyAcrossEpochs(t *testing.T) {
	for _, saturated := range []bool{false, true} {
		t.Run(map[bool]string{false: "logical recency", true: "saturating ordinal"}[saturated], func(t *testing.T) {
			tr, err := New(Config{MaxFlows: 1, IdleTimeout: time.Minute, HalfOpenTimeout: time.Minute})
			require.NoError(t, err)
			if saturated {
				tr.touches.Store(^uint64(0) - 1)
			}
			future := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
			ancient := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
			_, err = tr.Observe(Observation{ClockDomain: clockdomain.Live, Envelope: testEnv(future, false), TimestampKnown: true})
			require.NoError(t, err)
			evicted, err := tr.Observe(Observation{ClockDomain: clockdomain.Replay, Envelope: testEnv(ancient, false), TimestampKnown: true})
			require.NoError(t, err)
			require.Len(t, evicted, 1)
			require.Equal(t, future, evicted[0].Envelope().Timestamp, "ancient replay is newer admission despite its timestamp")
			require.Len(t, tr.CloseDomain(clockdomain.Replay), 1)
			require.Empty(t, tr.CloseDomain(clockdomain.Live))
			if saturated {
				require.Equal(t, ^uint64(0), tr.touches.Load())
			}
		})
	}
}

func TestNativeTCPPressureUsesElapsedActivityWithinDomain(t *testing.T) {
	tr, err := New(Config{MaxFlows: 2, IdleTimeout: time.Minute, HalfOpenTimeout: time.Minute})
	require.NoError(t, err)
	first := time.Unix(82000, 0)
	now := time.Time{}
	for i, port := range []uint16{40000, 40001, 40002} {
		// The newest elapsed observation has the oldest hardware timestamp.
		env := testEnv(first.Add(-time.Duration(i)*time.Hour), false)
		env.Flow.SourcePort = port
		evicted, err := tr.Observe(Observation{ClockDomain: clockdomain.NativeLiveFlow, Envelope: env, TimestampKnown: true, RetentionTime: &now})
		require.NoError(t, err)
		if i < 2 {
			require.Empty(t, evicted)
		} else {
			require.Len(t, evicted, 1)
			require.Equal(t, uint16(40000), evicted[0].Envelope().Flow.SourcePort)
			require.Equal(t, first, evicted[0].Envelope().Timestamp)
		}
		now = now.Add(time.Second)
	}
	require.Equal(t, 2, tr.Stats().Depth)
}
