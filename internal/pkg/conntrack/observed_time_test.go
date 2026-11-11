package conntrack

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestExplicitZeroObservationExpiresAtExactDeadline(t *testing.T) {
	tracker, err := New(Config{MaxFlows: 4, HalfOpenTimeout: time.Second, IdleTimeout: time.Minute})
	require.NoError(t, err)
	_, err = tracker.Observe(Observation{Envelope: testEnv(time.Time{}, false), TimestampKnown: true, TCP: &TCPFlags{SYN: true}})
	require.NoError(t, err)
	require.Empty(t, tracker.Expire(time.Time{}.Add(time.Second-time.Nanosecond)))
	expired := tracker.Expire(time.Time{}.Add(time.Second))
	require.Len(t, expired, 1)
	require.True(t, expired[0].Envelope().Timestamp.IsZero())
	require.Zero(t, expired[0].Duration)
}
