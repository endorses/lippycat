//go:build hunter || all

package stats

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQueueRefusalsAreSeparateMeasuredDetachedAndSaturating(t *testing.T) {
	c := New()
	initial := c.ToProto(0)
	require.NotNil(t, initial.BatchQueueRefusedPacketProducts)
	require.Zero(t, initial.GetBatchQueueRefusedPacketProducts())
	c.IncrementDropped(9) // Legacy non-queue failures do not imply queue refusal.
	c.IncrementRetirementDiscards(2)
	c.IncrementBatchQueueRefusedPacketProducts(3)
	snapshot := c.ToProto(0)
	require.EqualValues(t, 3, snapshot.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 11, snapshot.PacketsDropped, "stage subsets must not add to the compatibility aggregate")
	require.Zero(t, initial.GetBatchQueueRefusedPacketProducts())
	*snapshot.BatchQueueRefusedPacketProducts = 100
	require.EqualValues(t, 3, c.GetBatchQueueRefusedPacketProducts())
	c.IncrementBatchQueueRefusedPacketProducts(^uint64(0))
	c.IncrementBatchQueueRefusedPacketProducts(1)
	require.Equal(t, ^uint64(0), c.GetBatchQueueRefusedPacketProducts())
}
