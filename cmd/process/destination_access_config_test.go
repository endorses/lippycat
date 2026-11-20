//go:build processor || all

package process

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEventDestinationAccessCommandPresence(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventTransportFlags
	flag := ProcessCmd.Flags().Lookup("event-destination-access")
	require.NotNil(t, flag)
	saved, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		*viper.GetViper() = previous
		eventTransportFlags = previousFlags
		require.NoError(t, flag.Value.Set(saved))
		flag.Changed = changed
	})
	viper.Reset()
	eventTransportFlags = ProcessCmd.Flags()
	require.NoError(t, flag.Value.Set(flag.DefValue))
	flag.Changed = false
	viper.SetDefault("processor.forward_mode", "events")
	viper.SetDefault("processor.events.delivery_profile", "memory-only")
	viper.SetDefault("processor.events.spool.dir", "/unused/event-spool")
	viper.SetDefault("processor.events.spool.exhaustion_policy", "drop_oldest")

	config := processor.Config{}
	require.NoError(t, applyProcessEventTransportConfig(&config))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled}, config.UpstreamEventDestinationAccess)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("processor:\n  events:\n    destination_access: blocked\n")))
	require.NoError(t, applyProcessEventTransportConfig(&config))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, config.UpstreamEventDestinationAccess)
	require.NoError(t, flag.Value.Set("enabled"))
	flag.Changed = true
	require.NoError(t, applyProcessEventTransportConfig(&config))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, config.UpstreamEventDestinationAccess)
	require.NoError(t, flag.Value.Set("bad-mode"))
	require.ErrorContains(t, applyProcessEventTransportConfig(&config), "destination access must be enabled or blocked")
}

func TestExplicitEventAccessPreflightRejectsIneffectiveControl(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventTransportFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventTransportFlags = previousFlags })
	viper.Reset()
	eventTransportFlags = nil
	t.Setenv("LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS", "enabled")
	require.ErrorContains(t, validateEventAccessIntent(ProcessCmd), "requires bound event forwarding")
	t.Setenv("LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS", "bad-mode")
	require.ErrorContains(t, validateEventAccessIntent(ProcessCmd), "destination access must be enabled or blocked")
}
