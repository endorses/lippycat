package dns

import (
	"github.com/stretchr/testify/require"
	"net/netip"
	"testing"
	"time"
)

func TestCorrelationExplicitZeroAndUnclockedOverride(t *testing.T) {
	for _, unclocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "known", true: "unknown override"}[unclocked], func(t *testing.T) {
			c, err := NewCorrelator(CorrelationConfig{})
			require.NoError(t, err)
			q := CorrelationInput{Scope: "known-zero", Transport: 17, Source: netip.MustParseAddrPort("192.0.2.1:42000"), Destination: netip.MustParseAddrPort("192.0.2.53:53"), ID: 42, QuestionCount: 1, TimestampKnown: true, ObservedAt: time.Time{}}
			c.Observe(q)
			q.Source, q.Destination = q.Destination, q.Source
			q.Response = true
			q.ObservedAt = q.ObservedAt.Add(time.Second)
			if unclocked {
				require.False(t, c.ObserveUnclocked(q).Correlated)
			} else {
				result := c.Observe(q)
				require.True(t, result.Correlated)
				require.Equal(t, time.Second, result.RTT)
			}
		})
	}
}
