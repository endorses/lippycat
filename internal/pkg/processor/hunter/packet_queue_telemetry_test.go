package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketQueueHeartbeatReplacesDetachedCaptureSnapshot(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().PacketQueues)
	for _, value := range []*data.PacketQueueTelemetry{
		{},
		{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture-a", RegularLen: 3, RegularCapacity: 7}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input-a", ReservedBytes: 11, RegularReservedBytes: 5}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward-a", ReservedBytes: 11, BackingBytes: 7, CreditBytes: 4}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch-a", Len: 2, Capacity: 4}},
		{Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture-b"}},
	} {
		value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x07})
		want := packetqueuetelemetry.Clone(value)
		m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketQueues: value, CounterEpoch: "collector-unchanged"})
		got := snapshot()
		require.True(t, proto.Equal(want, got.PacketQueues))
		if value.Capture != nil {
			value.Capture.OwnerEpoch = "producer-reused"
			got.PacketQueues.Capture.OwnerEpoch = "consumer-reused"
		}
		if value.InputPayload != nil {
			value.InputPayload.ReservedBytes = 99
			got.PacketQueues.InputPayload.ReservedBytes = 88
		}

		require.True(t, proto.Equal(want, snapshot().PacketQueues), "known nested queue fields are detached; source replacement never accumulates gauges")
		require.Equal(t, "collector-unchanged", snapshot().CounterEpoch)
	}
	retained := snapshot().PacketQueues
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	require.True(t, proto.Equal(retained, snapshot().PacketQueues), "health-only heartbeat retains the last stats snapshot")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().PacketQueues, "stats-bearing legacy/unavailable report clears queue availability")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketQueues: retained})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().PacketQueues)
	require.Equal(t, "capture-b", retained.Capture.OwnerEpoch, "registration cannot mutate detached historical snapshots")
}

func TestPacketQueueHeartbeatHonorsExactRegistrationFence(t *testing.T) {
	m := NewManager("central", 1, nil)
	h := registerHeartbeatGeneration(t, m, 1)
	token := h.HeartbeatGeneration()
	stream, err := m.AdmitHeartbeatStream("edge", token)
	require.NoError(t, err)
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", token, 1, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketQueues: &data.PacketQueueTelemetry{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "old"}}})
	require.NoError(t, err)
	registerHeartbeatGeneration(t, m, 1)
	before := m.GetAll("edge")[0]
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", token, 2, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketQueues: &data.PacketQueueTelemetry{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "stale"}}})
	require.Error(t, err)
	require.Equal(t, before, m.GetAll("edge")[0])
}
