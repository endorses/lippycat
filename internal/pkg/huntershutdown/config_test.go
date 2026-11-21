package huntershutdown

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestShutdownLimitsTypedDefaultsOverridesAndRelationship(t *testing.T) {
	for _, tc := range []struct{ input, want Limits }{
		{Limits{}, Limits{5 * time.Second, 10 * time.Second}},
		{Limits{DrainTimeout: time.Second}, Limits{time.Second, 10 * time.Second}},
		{Limits{Timeout: 20 * time.Second}, Limits{5 * time.Second, 20 * time.Second}},
		{Limits{time.Nanosecond, time.Nanosecond}, Limits{time.Nanosecond, time.Nanosecond}},
	} {
		got, err := tc.input.Normalize()
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
	for _, tc := range []struct {
		input Limits
		key   string
	}{
		{Limits{DrainTimeout: -1}, "hunter.shutdown_drain_timeout_ms"},
		{Limits{Timeout: -1}, "hunter.shutdown_timeout_ms"},
		{Limits{Timeout: 4 * time.Second}, "must not exceed"},
		{Limits{11 * time.Second, 10 * time.Second}, "must not exceed"},
	} {
		_, err := tc.input.Normalize()
		require.ErrorContains(t, err, tc.key)
	}
}
