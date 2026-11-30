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
