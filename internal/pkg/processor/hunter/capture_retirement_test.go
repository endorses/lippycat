package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCaptureQueueRetiredPacketProductsStatsAreOptionalDetachedCumulativeSnapshots(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().CaptureQueueRetiredPacketProducts)
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		report := &management.HunterStats{PacketsDropped: 10, BatchChannelDrops: 10, CaptureQueueRetiredPacketProducts: count}
		wire, err := proto.Marshal(report)
		require.NoError(t, err)
		var decoded management.HunterStats
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, &decoded)
		require.Equal(t, count, snapshot().CaptureQueueRetiredPacketProducts)
		m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, &decoded)
		require.Equal(t, count, snapshot().CaptureQueueRetiredPacketProducts, "a repeated snapshot is not another increment")
		require.EqualValues(t, 10, snapshot().PacketsDropped)
		require.EqualValues(t, 10, snapshot().BatchChannelDrops)
		if count != nil {
			*decoded.CaptureQueueRetiredPacketProducts = 90
			*snapshot().CaptureQueueRetiredPacketProducts = 80
			require.Equal(t, count, snapshot().CaptureQueueRetiredPacketProducts, "status and input mutation cannot alter storage")
		}
	}
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, nil)
	require.Equal(t, proto.Uint64(7), snapshot().CaptureQueueRetiredPacketProducts, "no-stats heartbeat preserves the last snapshot")
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().CaptureQueueRetiredPacketProducts, "new legacy stats replace availability as well as values")
	m.UpdateHeartbeat("edge", 5, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{CaptureQueueRetiredPacketProducts: proto.Uint64(5)})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().CaptureQueueRetiredPacketProducts, "registration starts a new source observation lifetime")
}
