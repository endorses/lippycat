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

func TestBestEffortHandoffHeartbeatAndReportOwners(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	at := time.Now()
	for index, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		stats := &management.HunterStats{BestEffortHandedOffPacketProducts: count, CounterEpoch: "heartbeat", CountersSaturated: proto.Bool(true), BatchChannelDrops: 99}
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, stats)
		require.Equal(t, count, snapshot().BestEffortHandedOffPacketProducts)
		require.Equal(t, "heartbeat", snapshot().CounterEpoch)
		require.True(t, *snapshot().CountersSaturated)
		report := batchreport.New(&data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", Sequence: uint64(index + 1), Stats: &data.BatchStats{BestEffortHandedOffPacketProducts: count, CounterEpoch: "batch", CountersSaturated: proto.Bool(false)}}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", at.Add(time.Duration(index)*time.Second), management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, nil)
		require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, report, at.Add(time.Duration(index)*time.Second)))
		saved := m.PacketBatchReports()[0]
		require.Equal(t, count, saved.Stats.BestEffortHandedOffPacketProducts)
		require.Equal(t, "batch", saved.Stats.CounterEpoch)
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, saved.Replay)
		require.Equal(t, "session", saved.ProducerSessionId)
		require.Equal(t, "heartbeat", snapshot().CounterEpoch)
		require.EqualValues(t, 99, snapshot().BatchChannelDrops)
		m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, stats)
		require.Equal(t, count, snapshot().BestEffortHandedOffPacketProducts, "repeated cumulative snapshots do not sum")
		if count != nil {
			expected := *count
			*stats.BestEffortHandedOffPacketProducts = 17
			*snapshot().BestEffortHandedOffPacketProducts = 18
			*saved.Stats.BestEffortHandedOffPacketProducts = 19
			require.NotEqualValues(t, 17, *snapshot().BestEffortHandedOffPacketProducts)
			require.Equal(t, expected, *m.PacketBatchReports()[0].Stats.BestEffortHandedOffPacketProducts)
		}
	}
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, nil)
	require.NotNil(t, snapshot().BestEffortHandedOffPacketProducts)
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().BestEffortHandedOffPacketProducts)
	require.NotNil(t, m.PacketBatchReports()[0].Stats.BestEffortHandedOffPacketProducts, "heartbeat replacement does not rewrite historical batch reports")
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().BestEffortHandedOffPacketProducts)
	require.Empty(t, m.PacketBatchReports())
	require.ErrorIs(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, &management.PacketBatchReport{}, at.Add(time.Hour)), ErrPacketStreamRegistration)
}

func TestBestEffortPreSendHeartbeatOwnsSnapshot(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	stats := &management.HunterStats{
		BestEffortNoStreamPacketProducts:      proto.Uint64(0),
		BestEffortEncodingErrorPacketProducts: proto.Uint64(8),
	}
	m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, stats)
	*stats.BestEffortNoStreamPacketProducts = 20
	*stats.BestEffortEncodingErrorPacketProducts = 21
	snapshot := m.GetAll("edge")[0]
	require.Equal(t, proto.Uint64(0), snapshot.BestEffortNoStreamPacketProducts)
	require.Equal(t, proto.Uint64(8), snapshot.BestEffortEncodingErrorPacketProducts)
	*snapshot.BestEffortNoStreamPacketProducts = 22
	*snapshot.BestEffortEncodingErrorPacketProducts = 23
	snapshot = m.GetAll("edge")[0]
	require.Equal(t, proto.Uint64(0), snapshot.BestEffortNoStreamPacketProducts)
	require.Equal(t, proto.Uint64(8), snapshot.BestEffortEncodingErrorPacketProducts)
}
