package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRetirementStatsAreOptionalDetachedCumulativeSnapshots(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().RetirementDiscards)
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		report := &management.HunterStats{PacketsDropped: 10, BatchChannelDrops: 3, RetirementDiscards: count}
		wire, err := proto.Marshal(report)
		require.NoError(t, err)
		var decoded management.HunterStats
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, &decoded)
		require.Equal(t, count, snapshot().RetirementDiscards)
		m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, &decoded)
		require.Equal(t, count, snapshot().RetirementDiscards, "a repeated snapshot is not another increment")
		require.EqualValues(t, 10, snapshot().PacketsDropped)
		require.EqualValues(t, 3, snapshot().BatchChannelDrops)
		if count != nil {
			*decoded.RetirementDiscards = 90
			*snapshot().RetirementDiscards = 80
			require.Equal(t, count, snapshot().RetirementDiscards, "status and input mutation cannot alter storage")
		}
	}
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, nil)
	require.Equal(t, proto.Uint64(7), snapshot().RetirementDiscards, "no-stats heartbeat preserves the last snapshot")
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().RetirementDiscards, "new legacy stats replace availability as well as values")
	m.UpdateHeartbeat("edge", 5, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RetirementDiscards: proto.Uint64(5)})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().RetirementDiscards, "registration starts a new source observation lifetime")
}

func TestHeartbeatDiscardCausesReplaceIndependentlyAndOwnTheirSamples(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	update := func(stats *management.HunterStats) {
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, stats)
	}
	for _, stats := range []*management.HunterStats{
		{ShutdownDiscardedPacketProducts: proto.Uint64(0), ManagerRetirementDiscardedPacketProducts: proto.Uint64(7)},
		{ManagerRetirementDiscardedPacketProducts: proto.Uint64(0)},
		{ShutdownDiscardedPacketProducts: proto.Uint64(8)},
		{},
	} {
		input := proto.Clone(stats).(*management.HunterStats)
		update(input)
		first := snapshot()
		for _, ptr := range []*uint64{input.ShutdownDiscardedPacketProducts, input.ManagerRetirementDiscardedPacketProducts, first.ShutdownDiscardedPacketProducts, first.ManagerRetirementDiscardedPacketProducts} {
			if ptr != nil {
				*ptr = 99
			}
		}
		update(nil)
		got := snapshot()
		require.Equal(t, stats.ShutdownDiscardedPacketProducts, got.ShutdownDiscardedPacketProducts)
		require.Equal(t, stats.ManagerRetirementDiscardedPacketProducts, got.ManagerRetirementDiscardedPacketProducts)
	}
}
