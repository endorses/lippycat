package downstream

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/stretchr/testify/require"
)

func TestRelayBatchReportsStayWithinConfiguredCurrentOrigins(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { m.Shutdown(time.Second) })
	configured := map[string][]string{"relay": {"a", "b"}}
	m.ConfigurePacketBatchReportOrigins(configured)
	configured["relay"][0] = "forged"
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "test"))
	contract, ok := m.AdmitPacketStream("relay")
	require.True(t, ok)
	at := time.Now()
	for _, origin := range []string{"a", "b", "forged", "not-configured"} {
		report := batchreport.New(&data.PacketBatch{HunterId: origin, Sequence: 1, Stats: &data.BatchStats{TotalCaptured: 7}}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, "relay", at, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
		require.NoError(t, m.RecordPacketBatchReport(t.Context(), "relay", contract, report, at))
	}
	reports := m.PacketBatchReports()
	require.Len(t, reports, 2)
	require.Equal(t, "a", reports[0].SourceId)
	require.Equal(t, "b", reports[1].SourceId)
	require.Equal(t, reports[0].OwnerEpoch, reports[1].OwnerEpoch)
	ownerEpoch := reports[0].OwnerEpoch
	lastSeen := m.Get("relay").LastSeen
	reports[0].Stats.TotalCaptured = 999
	require.EqualValues(t, 7, m.PacketBatchReports()[0].Stats.TotalCaptured)
	latest := batchreport.New(&data.PacketBatch{HunterId: "a", Sequence: 0}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, "relay", at.Add(time.Second), management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "relay", contract, latest, at.Add(time.Second)))
	require.Nil(t, m.PacketBatchReports()[0].Stats)
	old := batchreport.New(&data.PacketBatch{HunterId: "a", Sequence: 100, Stats: &data.BatchStats{TotalCaptured: 999}}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, "relay", at, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "relay", contract, old, at))
	require.Nil(t, m.PacketBatchReports()[0].Stats)
	require.Equal(t, lastSeen, m.Get("relay").LastSeen, "diagnostic arrival never mints transport contact")
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "replacement"))
	require.Empty(t, m.PacketBatchReports())
	require.ErrorIs(t, m.RecordPacketBatchReport(t.Context(), "relay", contract, old, at.Add(2*time.Second)), ErrPacketStreamRegistration)
	newContract, ok := m.AdmitPacketStream("relay")
	require.True(t, ok)
	require.NoError(t, m.RecordPacketBatchReport(t.Context(), "relay", newContract, latest, at.Add(3*time.Second)))
	require.NotEqual(t, ownerEpoch, m.PacketBatchReports()[0].OwnerEpoch)
}
