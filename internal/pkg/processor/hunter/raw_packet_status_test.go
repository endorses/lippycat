package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawPacketStatusPreservesOptionalOwnedReportLifetime(t *testing.T) {
	m := NewManager("central", 1, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	require.Nil(t, snapshot().RawPackets)
	for _, raw := range []*management.RawPacketStatus{nil, {}, {Profile: "reliable", AckedSequence: 7, QueuedRecords: 3, SpoolLosses: &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "source-store", UnmeasuredRecords: 2, PurgedPacketProducts: 7}}} {
		m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RawPackets: raw})
		got := snapshot()
		require.Equal(t, raw, got.RawPackets)
		if raw != nil {
			original := proto.Clone(raw).(*management.RawPacketStatus)
			if raw.SpoolLosses != nil {
				raw.SpoolLosses.CounterEpoch = "new store"
				got.RawPackets.SpoolLosses.PurgedPacketProducts++
			}
			raw.AckedSequence = 99
			got.RawPackets.AckedSequence = 88
			require.True(t, proto.Equal(original, snapshot().RawPackets), "received and returned snapshots must not alias storage")
		}
	}
	retained := snapshot()
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	require.Equal(t, retained.RawPackets, snapshot().RawPackets, "health-only reports preserve last custody snapshot")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.Nil(t, snapshot().RawPackets, "new legacy report clears custody availability")
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{RawPackets: &management.RawPacketStatus{AckedSequence: 1}})
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().RawPackets, "registration resets source observation lifetime")
	require.NotNil(t, retained.RawPackets, "detached prior report retains its lifetime")
}
