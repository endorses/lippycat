//go:build hunter || all

package stats

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestApplicationFilterRejectionSaturatesWithinSourceEpoch(t *testing.T) {
	c := New()
	c.applicationFilterRejected.Store(math.MaxUint64 - 1)
	c.RecordApplicationFilterVerdict(true)
	last := c.ToProto(0)
	require.Equal(t, proto.Uint64(math.MaxUint64), last.ApplicationFilterRejectedPacketProducts)
	require.False(t, last.GetCountersSaturated())
	c.RecordApplicationFilterVerdict(false)
	require.False(t, c.ToProto(0).GetCountersSaturated())
	c.RecordApplicationFilterVerdict(true)
	end := c.ToProto(0)
	require.Equal(t, last.ApplicationFilterRejectedPacketProducts, end.ApplicationFilterRejectedPacketProducts)
	require.Equal(t, last.CounterEpoch, end.CounterEpoch)
	require.True(t, end.GetCountersSaturated())
	require.False(t, last.GetCountersSaturated())
	require.Zero(t, end.PacketsDropped)
	fresh := New().ToProto(0)
	require.NotEqual(t, fresh.CounterEpoch, end.CounterEpoch)
	require.Nil(t, fresh.ApplicationFilterRejectedPacketProducts)
}
