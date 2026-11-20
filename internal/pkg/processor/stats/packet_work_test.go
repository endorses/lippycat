package stats

import (
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestPacketWorkProviderUsesOneSnapshotForLegacyMirrors(t *testing.T) {
	var received, forwarded atomic.Uint64
	received.Store(99)
	forwarded.Store(88)
	c := NewCollector("processor", &received, &forwarded)
	require.Nil(t, c.GetProto().PacketWorkCounters)
	require.EqualValues(t, 99, c.Get().TotalPacketsReceived)
	var calls uint64
	c.SetPacketWorkProvider(func() *management.PacketWorkCounters {
		calls++
		return &management.PacketWorkCounters{Version: 1, CounterEpoch: "owner", ProcessedPacketProducts: calls, UpstreamHandedOffPacketProducts: calls + 1, ProcessedSaturated: true}
	})
	s := c.GetProto()
	require.EqualValues(t, 1, calls)
	require.Equal(t, s.TotalPacketsReceived, s.PacketWorkCounters.ProcessedPacketProducts)
	require.Equal(t, s.TotalPacketsForwarded, s.PacketWorkCounters.UpstreamHandedOffPacketProducts)
	s.PacketWorkCounters.CounterEpoch = "changed"
	require.Equal(t, "owner", c.Get().PacketWorkCounters.CounterEpoch)
	value := &management.PacketWorkCounters{Version: 1, CounterEpoch: "stable"}
	c.SetPacketWorkProvider(func() *management.PacketWorkCounters { return value })
	c.Get().PacketWorkCounters.CounterEpoch = "mutated"
	require.Equal(t, "stable", value.CounterEpoch)
	require.Zero(t, c.GetProto().TotalPacketsReceived, "qualified zero is available")
	value.Version = 2
	s = c.GetProto()
	require.EqualValues(t, 2, s.PacketWorkCounters.Version, "future metadata remains available to forward")
	require.EqualValues(t, 99, s.TotalPacketsReceived, "unsupported metadata cannot reinterpret legacy values")
	c.SetPacketWorkProvider(nil)
	require.Nil(t, c.GetProto().PacketWorkCounters)
}
