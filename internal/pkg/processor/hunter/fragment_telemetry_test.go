package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestFragmentHeartbeatReplacesDetachedCaptureSnapshot(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().Fragments)
	for _, value := range []*management.FragmentTelemetry{
		{},
		{Version: 1, CaptureEpoch: "capture-a", Mode: "live", Ipv4: &management.IPv4FragmentTelemetry{ObservedFragments: 10, RejectionReasons: &management.FragmentRejectionReasons{OverlapConflict: 3}}, Ipv6: &management.IPv6FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{}}},
		{Version: 1, CaptureEpoch: "capture-b", Mode: "offline_final", Ipv4: &management.IPv4FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{}}, Ipv6: &management.IPv6FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{}}},
	} {
		value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x07})
		want := proto.Clone(value).(*management.FragmentTelemetry)
		m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Fragments: value, CounterEpoch: "collector-unchanged"})
		got := snapshot()
		require.True(t, proto.Equal(want, got.Fragments))
		value.CaptureEpoch = "producer-reused"
		got.Fragments.CaptureEpoch = "consumer-reused"
		if value.Ipv4 != nil {
			value.Ipv4.RejectionReasons.OverlapConflict = 99
			got.Fragments.Ipv4.RejectionReasons.OverlapConflict = 88
		}
		require.True(t, proto.Equal(want, snapshot().Fragments), "nested reasons and unknown fields are owned; capture replacement never adds counters")
		require.Equal(t, "collector-unchanged", snapshot().CounterEpoch)
	}
	retained := snapshot().Fragments
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	require.True(t, proto.Equal(retained, snapshot().Fragments), "health-only heartbeat retains the last stats snapshot")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().Fragments, "stats-bearing legacy/unavailable report clears fragment availability")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Fragments: retained})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().Fragments)
	require.Equal(t, "capture-b", retained.CaptureEpoch, "registration cannot mutate detached historical snapshots")
}

func TestFragmentHeartbeatHonorsExactRegistrationFence(t *testing.T) {
	m := NewManager("central", 1, nil)
	h := registerHeartbeatGeneration(t, m, 1)
	token := h.HeartbeatGeneration()
	stream, err := m.AdmitHeartbeatStream("edge", token)
	require.NoError(t, err)
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", token, 1, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Fragments: &management.FragmentTelemetry{CaptureEpoch: "old"}})
	require.NoError(t, err)
	registerHeartbeatGeneration(t, m, 1)
	before := m.GetAll("edge")[0]
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", token, 2, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Fragments: &management.FragmentTelemetry{CaptureEpoch: "stale"}})
	require.Error(t, err)
	require.Equal(t, before, m.GetAll("edge")[0])
}
