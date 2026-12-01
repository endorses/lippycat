package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestQueuedBoundaryRefusedPacketProductsHeartbeatAndReportOwners(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	at := time.Now()
	for index, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		stats := &management.HunterStats{QueuedBoundaryRefusedPacketProducts: count, NativeAnalysisLostOriginalRecords: count, CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(true), BatchChannelDrops: 99}
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, stats)
		require.Equal(t, count, snapshot().QueuedBoundaryRefusedPacketProducts)
		require.Equal(t, count, snapshot().NativeAnalysisLostOriginalRecords)
		require.Equal(t, "heartbeat", snapshot().CounterEpoch)
		require.True(t, *snapshot().CountersSaturated)
		batch := &data.PacketBatch{
			HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", Sequence: uint64(index + 1),
			Stats: &data.BatchStats{QueuedBoundaryRefusedPacketProducts: count, NativeAnalysisLostOriginalRecords: count, CounterEpoch: "batch", CountersSaturated: proto.Bool(false)},
		}
		report := batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", at.Add(time.Duration(index)*time.Second), management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, nil)
		require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, report, at.Add(time.Duration(index)*time.Second)))
		saved := m.PacketBatchReports()[0]
		require.Equal(t, count, saved.Stats.QueuedBoundaryRefusedPacketProducts)
		require.Equal(t, count, saved.Stats.NativeAnalysisLostOriginalRecords)
		require.Equal(t, "batch", saved.Stats.CounterEpoch)
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, saved.Replay)
		require.Equal(t, "session", saved.ProducerSessionId)
		require.Equal(t, "heartbeat", snapshot().CounterEpoch)
		require.EqualValues(t, 99, snapshot().BatchChannelDrops)
		m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, stats)
		require.Equal(t, count, snapshot().QueuedBoundaryRefusedPacketProducts, "repeated cumulative snapshots do not sum")
		require.Equal(t, count, snapshot().NativeAnalysisLostOriginalRecords)
		if count != nil {
			expected := *count
			*stats.QueuedBoundaryRefusedPacketProducts = 17
			*snapshot().QueuedBoundaryRefusedPacketProducts = 18
			*saved.Stats.QueuedBoundaryRefusedPacketProducts = 19
			*stats.NativeAnalysisLostOriginalRecords = 20
			*snapshot().NativeAnalysisLostOriginalRecords = 21
			*saved.Stats.NativeAnalysisLostOriginalRecords = 22
			require.NotEqualValues(t, 17, *snapshot().QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, expected, *snapshot().NativeAnalysisLostOriginalRecords)
			require.Equal(t, expected, *m.PacketBatchReports()[0].Stats.QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, expected, *m.PacketBatchReports()[0].Stats.NativeAnalysisLostOriginalRecords)
		}
	}
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, nil)
	require.NotNil(t, snapshot().QueuedBoundaryRefusedPacketProducts)
	require.NotNil(t, snapshot().NativeAnalysisLostOriginalRecords)
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().QueuedBoundaryRefusedPacketProducts)
	require.Nil(t, snapshot().NativeAnalysisLostOriginalRecords)
	require.NotNil(t, m.PacketBatchReports()[0].Stats.QueuedBoundaryRefusedPacketProducts, "heartbeat replacement does not rewrite historical batch reports")
	require.NotNil(t, m.PacketBatchReports()[0].Stats.NativeAnalysisLostOriginalRecords)
	m.UpdateHeartbeat("edge", 5, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{NativeAnalysisLostOriginalRecords: proto.Uint64(100)})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().QueuedBoundaryRefusedPacketProducts)
	require.Nil(t, snapshot().NativeAnalysisLostOriginalRecords)
	require.Empty(t, m.PacketBatchReports())
	require.ErrorIs(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, &management.PacketBatchReport{}, at.Add(time.Hour)), ErrPacketStreamRegistration)
}
