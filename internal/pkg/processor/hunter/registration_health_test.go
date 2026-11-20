package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type registrationHealthTopology struct{ updates []*management.TopologyUpdate }

func (p *registrationHealthTopology) PublishTopologyUpdate(update *management.TopologyUpdate) {
	p.updates = append(p.updates, proto.Clone(update).(*management.TopologyUpdate))
}

func TestRegistrationAwaitsFreshReportedSourceHealth(t *testing.T) {
	var manager *Manager
	var health [][3]uint32
	manager = NewManager("central", 1, func() {
		_, healthy, warning, failed, _ := manager.GetHealthStats()
		health = append(health, [3]uint32{healthy, warning, failed})
	})
	publisher := &registrationHealthTopology{}
	manager.SetTopologyPublisher(publisher)
	first, reconnect, err := manager.Register("edge", "first", nil, nil)
	require.NoError(t, err)
	require.False(t, reconnect)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, first.Status)
	require.False(t, first.StatsReported)
	require.Positive(t, first.LastHeartbeat, "registration starts the established timeout window")
	connected := publisher.updates[0].GetHunterConnected().Hunter
	require.Equal(t, management.HunterStatus_STATUS_WARNING, connected.Status)
	require.NotNil(t, connected.SourceStatsReported)
	require.False(t, *connected.SourceStatsReported)
	require.Nil(t, connected.Stats)
	require.Equal(t, [3]uint32{0, 1, 0}, health[0])

	for _, status := range []management.HunterStatus{management.HunterStatus_STATUS_HEALTHY, management.HunterStatus_STATUS_WARNING, management.HunterStatus_STATUS_ERROR} {
		previous := manager.GetAll("")[0]
		manager.UpdateHeartbeat("edge", time.Now().UnixNano(), status, &management.HunterStats{PacketsCaptured: 5})
		snapshot := manager.GetAll("")[0]
		require.Equal(t, status, snapshot.Status)
		require.True(t, snapshot.StatsReported)
		require.EqualValues(t, 5, snapshot.PacketsCaptured)
		transition := publisher.updates[len(publisher.updates)-1].GetHunterStatusChanged()
		require.Equal(t, previous.Status, transition.OldStatus)
		require.Equal(t, status, transition.NewStatus)
	}
	require.Equal(t, [][3]uint32{{0, 1, 0}, {1, 0, 0}, {0, 1, 0}, {0, 0, 1}}, health, "status-only changes update aggregate health without filter changes")
	before := manager.GetAll("")[0]
	replacement, reconnect, err := manager.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.True(t, reconnect)
	require.NotSame(t, first, replacement)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, replacement.Status)
	require.False(t, replacement.StatsReported)
	require.Zero(t, replacement.PacketsCaptured)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, before.Status, "previous detached status retains its report lifetime")
	require.True(t, before.StatsReported)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, publisher.updates[len(publisher.updates)-1].GetHunterConnected().Hunter.Status)
	packets, ok := manager.AdmitPacketStream("edge")
	require.True(t, ok)
	require.NoError(t, manager.RecordPacketReceipt(context.Background(), "edge", packets, 1))
	require.Equal(t, management.HunterStatus_STATUS_WARNING, manager.GetAll("")[0].Status, "packet transport alone cannot prove source readiness")
	manager.UpdateHeartbeat("edge", time.Now().UnixNano(), management.HunterStatus_STATUS_HEALTHY, nil)
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, manager.GetAll("")[0].Status, "health is the source's reported state, independent of optional counters")
	require.False(t, manager.GetAll("")[0].StatsReported)
}

func TestStaleTopologyUsesActualPriorHealth(t *testing.T) {
	for _, state := range []struct {
		name   string
		status management.HunterStatus
		report bool
	}{
		{"pending registration", management.HunterStatus_STATUS_WARNING, false},
		{"reported warning", management.HunterStatus_STATUS_WARNING, true},
		{"reported healthy", management.HunterStatus_STATUS_HEALTHY, true},
		{"reported error", management.HunterStatus_STATUS_ERROR, true},
	} {
		t.Run(state.name, func(t *testing.T) {
			manager := NewManager("central", 1, nil)
			publisher := &registrationHealthTopology{}
			manager.SetTopologyPublisher(publisher)
			_, _, err := manager.Register("edge", "host", nil, nil)
			require.NoError(t, err)
			if state.report {
				manager.UpdateHeartbeat("edge", time.Now().UnixNano(), state.status, &management.HunterStats{})
			}
			require.Zero(t, manager.MarkStale(time.Hour), "fresh registration and reports retain the existing timeout")
			manager.mu.Lock()
			manager.hunters["edge"].receivedAt = time.Now().Add(-2 * time.Hour)
			manager.hunters["edge"].LastHeartbeat = manager.hunters["edge"].receivedAt.UnixNano()
			manager.mu.Unlock()
			before := len(publisher.updates)
			want := 1
			if state.status == management.HunterStatus_STATUS_ERROR {
				want = 0
			}
			require.Equal(t, want, manager.MarkStale(time.Hour))
			require.Len(t, publisher.updates, before+want)
			if want != 0 {
				transition := publisher.updates[before].GetHunterStatusChanged()
				require.Equal(t, state.status, transition.OldStatus)
				require.Equal(t, management.HunterStatus_STATUS_ERROR, transition.NewStatus)
			}
			snapshot := manager.GetAll("")[0]
			require.Equal(t, management.HunterStatus_STATUS_ERROR, snapshot.Status)
			require.Equal(t, state.report, snapshot.StatsReported, "timeout cannot invent or erase a source report")
			require.Zero(t, manager.MarkStale(time.Hour), "unchanged stale state publishes once")
			manager.UpdateHeartbeat("edge", time.Now().UnixNano(), management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
			require.Equal(t, management.HunterStatus_STATUS_HEALTHY, manager.GetAll("")[0].Status)
			recovered := publisher.updates[len(publisher.updates)-1].GetHunterStatusChanged()
			require.Equal(t, management.HunterStatus_STATUS_ERROR, recovered.OldStatus)
			require.Equal(t, management.HunterStatus_STATUS_HEALTHY, recovered.NewStatus)
		})
	}
}
