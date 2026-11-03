package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestManagerRegisterZeroMaxHuntersIsUnlimited(t *testing.T) {
	manager := NewManager("test-processor", 0, nil)

	for i := 0; i < 256; i++ {
		hunterID := fmt.Sprintf("hunter-%d", i)
		_, _, err := manager.Register(hunterID, "test-host", []string{"eth0"}, nil)
		require.NoError(t, err)
	}

	require.Len(t, manager.GetAll(""), 256)
}

func TestManagerHeartbeatPreservesNamedLossCounters(t *testing.T) {
	manager := NewManager("test-processor", 1, nil)
	_, _, err := manager.Register("hunter-1", "test-host", []string{"eth0"}, nil)
	require.NoError(t, err)

	stats := &management.HunterStats{
		PacketsDropped:                9,
		CaptureBufferRegularDrops:     4,
		CaptureBufferSipDrops:         2,
		CaptureBufferSipDemotions:     8,
		BatchChannelDrops:             3,
		CaptureBufferRegularLen:       10,
		CaptureBufferRegularCapacity:  20,
		CaptureBufferSipLen:           11,
		CaptureBufferSipCapacity:      21,
		CaptureBufferOutputLen:        12,
		CaptureBufferOutputCapacity:   22,
		RtpOwnershipUnresolved:        5,
		RtpOwnershipAmbiguous:         6,
		IdentityInheritanceSuppressed: 7,
		Detector: &management.DetectorTelemetry{
			FlowEntries: 42,
		},
	}
	manager.UpdateHeartbeat("hunter-1", 123, management.HunterStatus_STATUS_WARNING, stats)

	hunter, ok := manager.Get("hunter-1")
	require.True(t, ok)
	require.Equal(t, uint64(9), hunter.PacketsDropped)
	require.Equal(t, uint64(4), hunter.CaptureBufferRegularDrops)
	require.Equal(t, uint64(2), hunter.CaptureBufferSIPDrops)
	require.Equal(t, uint64(8), hunter.CaptureBufferSIPDemotions)
	require.Equal(t, uint64(3), hunter.BatchChannelDrops)
	require.Equal(t, uint64(10), hunter.CaptureBufferRegularLen)
	require.Equal(t, uint64(20), hunter.CaptureBufferRegularCapacity)
	require.Equal(t, uint64(11), hunter.CaptureBufferSIPLen)
	require.Equal(t, uint64(21), hunter.CaptureBufferSIPCapacity)
	require.Equal(t, uint64(12), hunter.CaptureBufferOutputLen)
	require.Equal(t, uint64(22), hunter.CaptureBufferOutputCapacity)
	require.Equal(t, uint64(5), hunter.RTPOwnershipUnresolved)
	require.Equal(t, uint64(6), hunter.RTPOwnershipAmbiguous)
	require.Equal(t, uint64(7), hunter.IdentityInheritanceSuppressed)
	require.Equal(t, uint64(42), hunter.Detector.FlowEntries)
	stats.Detector.FlowEntries = 99
	require.Equal(t, uint64(42), hunter.Detector.FlowEntries, "heartbeat telemetry must be snapshotted")
}

func TestManagerSIPPairPressurePresenceSurvivesHeartbeatAndDetachedSnapshots(t *testing.T) {
	manager := NewManager("processor", 1, nil)
	_, _, err := manager.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { values := manager.GetAll("edge"); require.Len(t, values, 1); return values[0] }
	for _, pressure := range []*uint64{nil, proto.Uint64(0), proto.Uint64(5)} {
		original := &management.HunterHeartbeat{HunterId: "edge", Stats: &management.HunterStats{Detector: &management.DetectorTelemetry{SipIpPairPressureEpisodes: pressure}}}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		var received management.HunterHeartbeat
		require.NoError(t, proto.Unmarshal(encoded, &received))
		require.Equal(t, pressure, received.Stats.Detector.SipIpPairPressureEpisodes, "wire must distinguish absent from explicit zero")
		manager.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, received.Stats)
		saved := snapshot()
		require.Equal(t, pressure, saved.Detector.SipIpPairPressureEpisodes)
		if pressure != nil {
			*received.Stats.Detector.SipIpPairPressureEpisodes = 99
			require.Equal(t, *pressure, *snapshot().Detector.SipIpPairPressureEpisodes, "stored telemetry must detach the heartbeat optional value")
			*saved.Detector.SipIpPairPressureEpisodes = 77
			require.Equal(t, *pressure, *snapshot().Detector.SipIpPairPressureEpisodes, "GetAll optional values must be detached from storage")
		}
	}
	manager.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, nil)
	require.Equal(t, proto.Uint64(5), snapshot().Detector.SipIpPairPressureEpisodes, "missing stats preserve previous snapshot")
	manager.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Detector: &management.DetectorTelemetry{}})
	require.Nil(t, snapshot().Detector.SipIpPairPressureEpisodes, "new absent field clears previous capability value")
	manager.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{Detector: &management.DetectorTelemetry{SipIpPairPressureEpisodes: proto.Uint64(5)}})
	manager.UpdateHeartbeat("edge", 5, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().Detector, "new stats without detector clear previous telemetry")
}
