package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPacketQueueRemoteConversionKeepsPresenceAndDetaches(t *testing.T) {
	client := &Client{addr: "processor.test:55555"}
	for _, value := range []*data.PacketQueueTelemetry{nil, {}, {Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "zero"}}, {Version: 99, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "future", Len: 7, Capacity: 9}}} {
		got := client.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{PacketQueues: value}})
		if value == nil {
			require.Nil(t, got.PacketQueues)
			continue
		}
		require.NotNil(t, got.PacketQueues)
		require.Equal(t, value.Version, got.PacketQueues.Version)
		value.Version = 71
		require.NotEqual(t, uint32(71), got.PacketQueues.Version)
		if value.BatchQueue != nil {
			value.BatchQueue.Len = 99
			require.EqualValues(t, 7, got.PacketQueues.BatchQueue.Len)
		}
	}
	require.Nil(t, client.convertToHunterInfo(&management.ConnectedHunter{}).PacketQueues)
}
