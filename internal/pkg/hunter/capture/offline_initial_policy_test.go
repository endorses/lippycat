//go:build hunter || all

package capture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestOfflineInitialPolicyValidationDoesNotLaunchOrRewind(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{marker: 1, at: 1, port: 55000}, finiteManagerRecord{marker: 2, at: 2, port: 55001})
	manager := New(Config{HunterID: "finite-initial", OfflineFiles: []string{path}, BufferSize: 4}, t.Context())
	t.Cleanup(manager.Stop)
	require.Error(t, manager.ApplyInitialFilters([]*management.Filter{nil}))
	require.Error(t, manager.Restart([]*management.Filter{nil}))
	require.Nil(t, manager.GetPacketBuffer())
	require.Nil(t, manager.Completion())
	filters := []*management.Filter{{Id: "initial", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "udp dst port 55001"}}
	require.NoError(t, manager.ApplyInitialFilters(filters))
	require.NoError(t, manager.Restart(filters), "signed initial policy validates without launching a finite pass")
	require.Nil(t, manager.GetPacketBuffer(), "preactivation policy validation must not prepare a queue or source")
	require.Nil(t, manager.Completion())
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.NoError(t, manager.Start(filters))
	completion := manager.Completion()
	require.NoError(t, finiteManagerWait(t, manager))
	require.Equal(t, []byte{2}, finiteManagerMarkers(t, finiteManagerDrain(t, manager)))
	require.ErrorContains(t, manager.ApplyInitialFilters(nil), "offline")
	require.ErrorContains(t, manager.Restart(filters), "offline")
	require.Same(t, completion.generation, manager.Completion().generation)
	require.ErrorContains(t, manager.Start(filters), "cannot be started again")
}
