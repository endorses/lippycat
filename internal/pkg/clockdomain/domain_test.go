package clockdomain

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOwnedReplayClockIdentityPreservesNativePrefixes(t *testing.T) {
	require.Equal(t, "\x00", Live.Prefix())
	require.Equal(t, "\x01", Replay.Prefix())
	seen := make(map[string]bool)
	for i := 0; i < 300; i++ {
		d := NewReplay()
		require.True(t, d.Valid())
		require.True(t, d.OwnedReplay())
		require.Len(t, d.Prefix(), 9)
		require.False(t, seen[d.Prefix()], "all token bits, including values beyond one byte, enter the namespace")
		seen[d.Prefix()] = true
	}
	require.False(t, Domain(2).Valid())
	require.False(t, Domain(math.MaxUint64).Valid())
}

func TestLiveFlowRetentionDomainsCannotSelectCaptureOwnership(t *testing.T) {
	seen := map[string]bool{Live.Prefix(): true, Replay.Prefix(): true, NewReplay().Prefix(): true}
	for _, domain := range []Domain{NativeLiveFlow, RemoteLiveFlow} {
		require.True(t, domain.ValidRetention())
		require.False(t, domain.Valid())
		require.False(t, domain.OwnedReplay())
		require.False(t, seen[domain.Prefix()])
		seen[domain.Prefix()] = true
	}
}
