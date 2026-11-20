package types

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestCloneOptionalUint64PreservesAbsentZeroAndValue(t *testing.T) {
	require.Nil(t, CloneOptionalUint64(nil))
	for _, n := range []uint64{0, 7} {
		source := n
		got := CloneOptionalUint64(&source)
		source = 99
		require.Equal(t, n, *got)
	}
	source := []HunterInfo{{CounterEpoch: "source", SelectionRevalidationRejectedPacketProducts: 7, SelectionRevalidationRejectedPacketProductsKnown: true}}
	got := CloneHunterTelemetrySnapshots(source)
	source[0].SelectionRevalidationRejectedPacketProducts = 99
	require.EqualValues(t, 7, got[0].SelectionRevalidationRejectedPacketProducts)
	require.True(t, got[0].SelectionRevalidationRejectedPacketProductsKnown)
	require.Equal(t, "source", got[0].CounterEpoch)
}
