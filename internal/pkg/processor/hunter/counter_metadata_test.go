package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCounterMetadataOwnsSnapshotsAndFollowsSourceLifetime(t *testing.T) {
	m := NewManager("processor", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Empty(t, snapshot().CounterEpoch)
	require.Nil(t, snapshot().CountersSaturated)
	for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		report := &management.HunterStats{CounterEpoch: "collector-one", CountersSaturated: saturated, PacketsCaptured: 7}
		m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, report)
		require.Equal(t, "collector-one", snapshot().CounterEpoch)
		require.Equal(t, saturated, snapshot().CountersSaturated)
		if saturated != nil {
			want := *saturated
			*saturated = !want
			*snapshot().CountersSaturated = !want
			require.Equal(t, want, *snapshot().CountersSaturated, "input and output mutation cannot alter stored telemetry")
		}
	}
	m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, nil)
	require.Equal(t, "collector-one", snapshot().CounterEpoch)
	require.Equal(t, proto.Bool(true), snapshot().CountersSaturated, "health-only heartbeat preserves the last counter snapshot")
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{CounterEpoch: "collector-two", CountersSaturated: proto.Bool(false), PacketsCaptured: 1})
	require.Equal(t, "collector-two", snapshot().CounterEpoch)
	require.Equal(t, proto.Bool(false), snapshot().CountersSaturated, "a new producer lifetime must not inherit saturation")
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Empty(t, snapshot().CounterEpoch)
	require.Nil(t, snapshot().CountersSaturated, "legacy stats explicitly replace availability; never fabricate measured false")
	m.UpdateHeartbeat("edge", 5, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{CounterEpoch: "collector-three", CountersSaturated: proto.Bool(true)})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Empty(t, snapshot().CounterEpoch)
	require.Nil(t, snapshot().CountersSaturated, "registration begins a new observation lifetime")
}
