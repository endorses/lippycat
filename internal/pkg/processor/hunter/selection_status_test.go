package hunter

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestHeartbeatSelectionContextOwnsSnapshotsAndResetsAvailability(t *testing.T) {
	manager := NewManager("processor", 1, nil)
	_, _, err := manager.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	snapshot := func() *ConnectedHunter { return manager.GetAll("edge")[0] }
	require.Nil(t, snapshot().ProcessorSelection)
	selection := &management.ProcessorSelectionStatus{State: "connected", Reason: "ready", Candidates: []string{"one", "two"}, ActiveEndpoint: "one", FailoverCount: 2}
	manager.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_ERROR, &management.HunterStats{ProcessorSelection: selection})
	require.True(t, proto.Equal(selection, snapshot().ProcessorSelection))
	selection.State, selection.Candidates[0] = "reused", "changed"
	got := snapshot()
	got.ProcessorSelection.Reason = "mutated"
	got.ProcessorSelection.Candidates[1] = "mutated"
	require.Equal(t, "connected", snapshot().ProcessorSelection.State)
	require.Equal(t, []string{"one", "two"}, snapshot().ProcessorSelection.Candidates)
	require.Equal(t, "ready", snapshot().ProcessorSelection.Reason)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, snapshot().Status, "transport details cannot override source-reported health")
	manager.UpdateHeartbeat("edge", 2, management.HunterStatus_STATUS_ERROR, nil)
	require.NotNil(t, snapshot().ProcessorSelection, "missing stats preserve the last source snapshot")
	manager.UpdateHeartbeat("edge", 3, management.HunterStatus_STATUS_WARNING, &management.HunterStats{})
	require.Nil(t, snapshot().ProcessorSelection, "an explicitly new legacy snapshot clears unsupported details")
	manager.UpdateHeartbeat("edge", 4, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{ProcessorSelection: selection})
	_, _, err = manager.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.Nil(t, snapshot().ProcessorSelection, "new registration has a new observation lifetime")
	require.Equal(t, management.HunterStatus_STATUS_WARNING, snapshot().Status)
}
