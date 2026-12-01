//go:build hunter || all

package forwarding

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawDestinationRefusalCarriedBatchSnapshots(t *testing.T) {
	c := stats.New()
	var carried []*data.BatchStats
	manager := New(Config{DeferAdmission: true, BatchSink: func(batch *pipeline.PacketBatch) error {
		wire, err := grpcadapter.ToPacketBatch(batch)
		if err != nil {
			return err
		}
		carried = append(carried, wire.Stats)
		return nil
	}}, c, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	publish := func() {
		manager.AddPacketToBatch(packet())
		manager.SendBatch()
	}

	publish()
	c.EnableRawDestinationRefusalCounters()
	c.EnableCaptureQueueGateCounters()
	publish()
	c.RecordRawDestinationRefusedPacketProducts(3)
	c.RecordCaptureQueueGateRefusal(false)
	publish()
	c.RecordRawDestinationRefusedPacketProducts(2)
	c.RecordCaptureQueueGateRefusal(true)

	require.Len(t, carried, 3)
	require.Nil(t, carried[0].RawDestinationRefusedPacketProducts)
	require.NotNil(t, carried[1].RawDestinationRefusedPacketProducts)
	require.Zero(t, carried[1].GetRawDestinationRefusedPacketProducts())
	require.EqualValues(t, 3, carried[2].GetRawDestinationRefusedPacketProducts())
	heartbeat := c.ToProto(0)
	require.EqualValues(t, 5, heartbeat.GetRawDestinationRefusedPacketProducts())
	require.Nil(t, carried[0].CaptureQueueDestinationRefusedPacketProducts)
	require.Nil(t, carried[0].CaptureQueueShutdownRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), carried[1].CaptureQueueDestinationRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), carried[1].CaptureQueueShutdownRefusedPacketProducts)
	require.Equal(t, proto.Uint64(1), carried[2].CaptureQueueDestinationRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), carried[2].CaptureQueueShutdownRefusedPacketProducts)
	require.Equal(t, proto.Uint64(1), heartbeat.CaptureQueueDestinationRefusedPacketProducts)
	require.Equal(t, proto.Uint64(1), heartbeat.CaptureQueueShutdownRefusedPacketProducts)
	for _, batch := range carried {
		require.Equal(t, heartbeat.CounterEpoch, batch.CounterEpoch)
		require.Zero(t, batch.GetDropped())
		require.Zero(t, batch.GetBatchChannelDrops())
		require.Zero(t, batch.GetRetirementDiscards())
	}
}
