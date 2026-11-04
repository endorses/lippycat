//go:build hunter || all

package connection

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
)

func (*teardownStats) IncrementRetirementDiscards(uint64) {}
func (*teardownStats) GetDropCounts() (uint64, uint64)    { return 0, 0 }

func TestCaptureQueueProjectionPreservesRetirementInHeartbeatTotal(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 1)
	defer buffer.Close()
	for range 20 {
		buffer.Send(capture.PacketInfo{})
	}
	collector := stats.New()
	collector.IncrementDropped(3)
	collector.IncrementRetirementDiscards(2)
	heartbeat := collector.ToProto(0)
	applyCaptureBufferStats(heartbeat, buffer)
	require.Positive(t, heartbeat.CaptureBufferRegularDrops)
	require.EqualValues(t, 3, heartbeat.BatchChannelDrops)
	require.EqualValues(t, 2, heartbeat.GetRetirementDiscards())
	require.Equal(t, heartbeat.CaptureBufferRegularDrops+heartbeat.CaptureBufferSipDrops+3+2, heartbeat.PacketsDropped)
	applyCaptureBufferStats(heartbeat, buffer)
	require.Equal(t, heartbeat.CaptureBufferRegularDrops+heartbeat.CaptureBufferSipDrops+3+2, heartbeat.PacketsDropped, "repeated snapshots do not sum losses twice")
}
