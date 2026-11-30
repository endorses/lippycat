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
	c.RecordBatchQueueRefusedPacketProducts(3)
	snapshot := c.ToProto(0)
	require.EqualValues(t, 3, snapshot.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 12, snapshot.BatchChannelDrops)
	require.EqualValues(t, 14, snapshot.PacketsDropped, "the compatibility aggregate includes the queue-refused subset once")
	require.Zero(t, initial.GetBatchQueueRefusedPacketProducts())
	*snapshot.BatchQueueRefusedPacketProducts = 100
	require.EqualValues(t, 3, c.GetBatchQueueRefusedPacketProducts())
	c.RecordBatchQueueRefusedPacketProducts(^uint64(0))
	c.RecordBatchQueueRefusedPacketProducts(1)
	saturated := c.ToProto(0)
	require.Equal(t, ^uint64(0), saturated.GetBatchQueueRefusedPacketProducts())
	require.Equal(t, ^uint64(0), saturated.BatchChannelDrops)
	require.True(t, saturated.GetCountersSaturated())
}
