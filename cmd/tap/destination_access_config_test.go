//go:build tap || all

package tap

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
	flag := TapCmd.PersistentFlags().Lookup("event-destination-access")
	require.NotNil(t, flag)
	saved, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		*viper.GetViper() = previous
		eventTransportFlags = previousFlags
		require.NoError(t, flag.Value.Set(saved))
		flag.Changed = changed
	})
	viper.Reset()
	eventTransportFlags = TapCmd.PersistentFlags()
	require.NoError(t, flag.Value.Set(flag.DefValue))
	flag.Changed = false
	viper.SetDefault("tap.forward_mode", "events")
	viper.SetDefault("tap.events.delivery_profile", "memory-only")
	viper.SetDefault("tap.events.spool.dir", "/unused/event-spool")
	viper.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
	viper.SetDefault("tap.events.ingress.profile", "memory-only")
	viper.SetDefault("tap.events.ingress.max_batch_bytes", 4*1024*1024)
	config := processor.Config{}
	require.NoError(t, applyTapEventTransportConfig(&config, nil))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled}, config.UpstreamEventDestinationAccess)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  events:\n    destination_access: blocked\n")))
	require.NoError(t, applyTapEventTransportConfig(&config, nil))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, config.UpstreamEventDestinationAccess)
	require.NoError(t, flag.Value.Set("enabled"))
	flag.Changed = true
	require.NoError(t, applyTapEventTransportConfig(&config, nil))
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, config.UpstreamEventDestinationAccess)
	require.NoError(t, flag.Value.Set("bad-mode"))
	require.ErrorContains(t, applyTapEventTransportConfig(&config, nil), "destination access must be enabled or blocked")
}

func TestExplicitEventAccessPreflightRejectsIneffectiveControl(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventTransportFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventTransportFlags = previousFlags })
	viper.Reset()
	eventTransportFlags = nil
	t.Setenv("LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS", "enabled")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), "requires bound event forwarding")
	t.Setenv("LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS", "bad-mode")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), "destination access must be enabled or blocked")
}
