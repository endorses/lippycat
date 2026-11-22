package radius

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNormalizeCorrelatorConfigIsPureAndMatchesConstructor(t *testing.T) {
	calls := 0
	clock := func() time.Time { calls++; return time.Unix(100, 0) }
	normalized, err := NormalizeCorrelatorConfig(CorrelatorConfig{Now: clock})
	require.NoError(t, err)
	require.Zero(t, calls)
	require.Equal(t, 30*time.Second, normalized.Lifetime)
	require.Equal(t, normalized.Lifetime, normalized.QuietGuard)
	require.Equal(t, time.Second, normalized.CleanupInterval)
	require.Equal(t, 65536, normalized.MaxCandidates)
	require.Equal(t, 4, normalized.MaxPerKey)
	require.Equal(t, 65536, normalized.MaxSuppressionKeys)
	require.EqualValues(t, 64<<20, normalized.CandidateBytes)
	require.EqualValues(t, 96<<20, normalized.TotalBytes)
	correlator, err := NewCorrelator(CorrelatorConfig{Now: clock})
	require.NoError(t, err)
	defer correlator.Close()
	require.Zero(t, calls)
	require.Equal(t, normalized.MaxCandidates, correlator.config.MaxCandidates)
	require.Equal(t, normalized.CandidateBytes, correlator.config.CandidateBytes)
	for _, invalid := range []CorrelatorConfig{{MaxPerKey: 17}, {MaxCandidates: -1}, {CandidateBytes: 1}, {TotalBytes: 1}, {Lifetime: time.Nanosecond}, {QuietGuard: time.Second}} {
		invalid.Now = clock
		_, pureErr := NormalizeCorrelatorConfig(invalid)
		_, constructorErr := NewCorrelator(invalid)
		require.Error(t, pureErr)
		require.EqualError(t, constructorErr, pureErr.Error())
		require.Zero(t, calls)
	}
}
