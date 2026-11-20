package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTCPDiagnosticsHeartbeatReplacesDetachedRunSnapshot(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().TcpCounters)
	for _, value := range []*management.DiagnosticCounterMetadata{
		{},
		{Version: 1, CounterEpoch: "run-a"},
		{Version: 2, CounterEpoch: "future", CountersSaturated: true},
		{Version: 1, CounterEpoch: "run-b", CountersSaturated: true},
	} {
		value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x07})
		want := proto.Clone(value).(*management.DiagnosticCounterMetadata)
		m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{TcpCounters: value, CounterEpoch: "collector-unchanged"})
		got := snapshot()
		require.True(t, proto.Equal(want, got.TcpCounters))
		value.CounterEpoch = "producer-reused"
		got.TcpCounters.CounterEpoch = "consumer-reused"
		require.True(t, proto.Equal(want, snapshot().TcpCounters), "unknown fields are owned; publication never adds counters")
		require.Equal(t, "collector-unchanged", snapshot().CounterEpoch)
	}
	retained := snapshot().TcpCounters
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	require.True(t, proto.Equal(retained, snapshot().TcpCounters), "health-only heartbeat retains the last stats snapshot")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().TcpCounters, "stats-bearing legacy/unavailable report clears TCP diagnostic availability")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{TcpCounters: retained})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().TcpCounters)
	require.Equal(t, "run-b", retained.CounterEpoch, "registration cannot mutate detached historical snapshots")
}
