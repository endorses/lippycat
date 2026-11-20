package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDirectBatchReportOwnsLatestArrivalWithoutHeartbeatMerge(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	at := time.Now()
	stats := &data.BatchStats{TotalCaptured: 7, CounterEpoch: "source", QueueGaugesAvailable: proto.Bool(false), CountersSaturated: proto.Bool(true)}
	stats.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x07})
	batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", Sequence: 99, TimestampNs: 1 << 62, Stats: stats}
	report := batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", at, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, report, at))
	first := m.PacketBatchReports()[0]
	require.NotEmpty(t, first.OwnerEpoch)
	require.EqualValues(t, 7, first.Stats.TotalCaptured)
	require.Empty(t, first.Stats.ProtoReflect().GetUnknown())
	stats.TotalCaptured = 999
	*report.Stats.QueueGaugesAvailable = true
	require.False(t, *m.PacketBatchReports()[0].Stats.QueueGaugesAvailable)
	first.Stats.TotalCaptured = 888
	require.EqualValues(t, 7, m.PacketBatchReports()[0].Stats.TotalCaptured)
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketsCaptured: 123, CounterEpoch: "heartbeat"})
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_WARNING, nil)
	require.EqualValues(t, 7, m.PacketBatchReports()[0].Stats.TotalCaptured)
	require.Equal(t, "heartbeat", m.GetAll("edge")[0].CounterEpoch)
	require.Nil(t, m.GetAll("edge")[0].batchReport, "status identity copies do not borrow private diagnostic state")
	batch.Sequence, batch.Stats = 1, nil
	latest := batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", at.Add(time.Second), management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, latest, at.Add(time.Second)))
	require.Nil(t, m.PacketBatchReports()[0].Stats, "latest absence replaces earlier source availability")
	require.EqualValues(t, 1, m.PacketBatchReports()[0].BatchSequence, "sender sequence is not receiver arrival order")
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, report, at))
	require.Nil(t, m.PacketBatchReports()[0].Stats, "slower old validation cannot replace newer arrival")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, m.RecordPacketBatchReport(ctx, "edge", contract, report, at.Add(2*time.Second)), context.Canceled)
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Empty(t, m.PacketBatchReports())
	require.ErrorIs(t, m.RecordPacketBatchReport(t.Context(), "edge", contract, report, at.Add(2*time.Second)), ErrPacketStreamRegistration)
	fresh, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "edge", fresh, latest, at.Add(3*time.Second)))
	require.NotEqual(t, first.OwnerEpoch, m.PacketBatchReports()[0].OwnerEpoch)
}
