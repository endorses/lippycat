package hunter

import (
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestSourceStatsReportedFollowsRegistrationAndReports(t *testing.T) {
	m := NewManager("processor", 0, nil)
	_, _, err := m.Register("edge", "host", []string{"eth0"}, &management.HunterCapabilities{FilterTypes: []string{"dns_domain"}})
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { h := m.GetAll("edge"); require.Len(t, h, 1); return h[0] }
	require.False(t, snapshot().StatsReported)
	m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, nil)
	require.False(t, snapshot().StatsReported)
	m.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	require.True(t, snapshot().StatsReported)
	require.Zero(t, snapshot().AnalysisLosses)
	m.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{AnalysisLosses: 7, Detector: &management.DetectorTelemetry{FlowEntries: 8}})
	before := snapshot()
	m.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, nil)
	require.True(t, snapshot().StatsReported)
	require.Equal(t, uint64(7), snapshot().AnalysisLosses)
	before.Interfaces[0] = "mutated"
	before.Capabilities.FilterTypes[0] = "mutated"
	before.Detector.FlowEntries = 99
	require.Equal(t, []string{"eth0"}, snapshot().Interfaces)
	require.Equal(t, []string{"dns_domain"}, snapshot().Capabilities.FilterTypes)
	require.Equal(t, uint64(8), snapshot().Detector.FlowEntries)
	_, reconnect, err := m.Register("edge", "new-host", nil, nil)
	require.NoError(t, err)
	require.True(t, reconnect)
	require.False(t, snapshot().StatsReported)
	require.Zero(t, snapshot().AnalysisLosses)
	require.True(t, before.StatsReported, "detached prior snapshot survives replacement")
}

func TestStatusSnapshotsCoherentlyPairReportAvailabilityAndCounters(t *testing.T) {
	m := NewManager("processor", 0, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint64(1); i <= 500; i++ {
			m.UpdateHeartbeat("edge", int64(i), management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{CaptureLosses: i, AnalysisLosses: i, QueueLosses: i, UnsupportedKindLosses: i, TransportLosses: i})
		}
	}()
	defer wg.Wait()
	for i := 0; i < 500; i++ {
		got := m.GetAll("edge")[0]
		if !got.StatsReported {
			require.Zero(t, got.AnalysisLosses)
		}
		require.Equal(t, got.CaptureLosses, got.AnalysisLosses)
		require.Equal(t, got.AnalysisLosses, got.QueueLosses)
		require.Equal(t, got.QueueLosses, got.UnsupportedKindLosses)
		require.Equal(t, got.UnsupportedKindLosses, got.TransportLosses)
	}
	wg.Wait()
}

type availabilityTopologyPublisher struct{ updates []*management.TopologyUpdate }

func (p *availabilityTopologyPublisher) PublishTopologyUpdate(update *management.TopologyUpdate) {
	p.updates = append(p.updates, update)
}
func TestConnectedTopologyEventExplicitlyMarksSourceStatsUnreported(t *testing.T) {
	m := NewManager("processor", 0, nil)
	publisher := &availabilityTopologyPublisher{}
	m.SetTopologyPublisher(publisher)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	require.Len(t, publisher.updates, 1)
	hunter := publisher.updates[0].GetHunterConnected().Hunter
	require.NotNil(t, hunter.SourceStatsReported)
	require.False(t, *hunter.SourceStatsReported)
}
