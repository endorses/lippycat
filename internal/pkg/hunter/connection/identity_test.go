//go:build hunter || all

package connection

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestRegistrationAssignmentPreservesConfiguredIdentity(t *testing.T) {
	for _, assigned := range []string{"hunter-a", ""} {
		t.Run("accepted_"+assigned, func(t *testing.T) {
			manager, client := newLegacyProcessorManager("packets", false)
			client.response.AssignedId = assigned
			require.NoError(t, manager.register())
			require.Equal(t, "hunter-a", manager.config.HunterID)
			require.Equal(t, "hunter-a", client.request.HunterId)
		})
	}
	t.Run("reject_before_publication", func(t *testing.T) {
		manager, client := newLegacyProcessorManager("packets", false)
		client.response.AssignedId = "different-hunter"
		client.response.Filters = []*management.Filter{{Id: "must-not-publish"}}
		require.ErrorContains(t, manager.register(), "incompatible hunter identity")
		require.Equal(t, "hunter-a", manager.config.HunterID)
		require.Nil(t, manager.registration)
		require.Zero(t, manager.filterManager.GetFilterCount())
		require.Zero(t, manager.acceptedMode)
		select {
		case <-manager.modeReady:
			t.Fatal("incompatible identity published a ready mode")
		default:
		}
	})
}
