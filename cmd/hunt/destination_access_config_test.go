//go:build hunter || all

package hunt

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/stretchr/testify/require"
)

func TestHunterEventDestinationAccessSelectedPresence(t *testing.T) {
	v, flags := hunterCommonFixture(t)
	flags.String("event-destination-access", "enabled", "")
	check := func(want destinationaccess.Intent) {
		t.Helper()
		common, err := resolveHunterCommonConfig(v, flags)
		require.NoError(t, err)
		var config hunter.Config
		common.apply(&config)
		require.Equal(t, want, config.EventDestinationAccess)
	}
	check(destinationaccess.Intent{Mode: destinationaccess.Enabled})
	loadEventSpoolAgeYAML(t, v, "hunter:\n  events:\n    destination_access: blocked\n")
	check(destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true})
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS", "enabled")
	check(destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true})
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS", "SECRET-invalid")
	require.NoError(t, flags.Set("event-destination-access", "blocked"))
	check(destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true})
	require.NoError(t, flags.Set("event-destination-access", "SECRET-invalid"))
	_, err := resolveHunterCommonConfig(v, flags)
	require.ErrorContains(t, err, "hunter.events.destination_access")
	require.NotContains(t, err.Error(), "SECRET")
}

func TestHunterEventDestinationAccessFlagIsInherited(t *testing.T) {
	flag := HuntCmd.PersistentFlags().Lookup("event-destination-access")
	require.NotNil(t, flag)
	require.Equal(t, "enabled", flag.DefValue)
}
