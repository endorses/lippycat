package pcaptypes

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestLiveSnaplenBounds(t *testing.T) {
	source := CreateLiveInterface("not-opened").(*liveInterface)
	for _, value := range []int{1, DefaultPcapSnapshotLen, MaxPcapSnapshotLen} {
		require.NoError(t, source.ConfigureSnaplen(value))
		require.Equal(t, value, source.snaplen)
	}
	for _, value := range []int{-1, 0, MaxPcapSnapshotLen + 1} {
		require.Error(t, source.ConfigureSnaplen(value))
		require.Equal(t, MaxPcapSnapshotLen, source.snaplen, "invalid request must not replace the last valid setting")
	}
}
