//go:build hunter || all

package stats

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrequeueBoundaryCounterAvailabilityAndSaturation(t *testing.T) {
	collector := New()
	require.Nil(t, collector.ToProto(0).PrequeueBoundaryRefusedPacketProducts)
	collector.EnablePrequeueBoundaryCounters()
	initial := collector.ToProto(0)
	require.NotNil(t, initial.PrequeueBoundaryRefusedPacketProducts)
	require.Zero(t, initial.GetPrequeueBoundaryRefusedPacketProducts())
	collector.RecordPrequeueBoundaryRefusedPacketProducts(math.MaxUint64)
	require.False(t, collector.ToProto(0).GetCountersSaturated())
	collector.RecordPrequeueBoundaryRefusedPacketProducts(1)
	saturated := collector.ToProto(0)
	require.True(t, saturated.GetCountersSaturated())
	require.Equal(t, uint64(math.MaxUint64), saturated.GetPrequeueBoundaryRefusedPacketProducts())
	require.Equal(t, saturated.GetPrequeueBoundaryRefusedPacketProducts(), saturated.GetBatchChannelDrops())
	require.Equal(t, initial.CounterEpoch, saturated.CounterEpoch)
	require.Zero(t, initial.GetPrequeueBoundaryRefusedPacketProducts())
}
