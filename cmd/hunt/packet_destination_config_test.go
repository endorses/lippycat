//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterPacketDestinationAccessSelectedIntent(t *testing.T) {
	flags := installCommonConfigFixture(t)
	v := viper.GetViper()
	flags.String("destination-access", "enabled", "")
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS"))
	check := func(want destinationaccess.Intent) {
		t.Helper()
		common, err := resolveHunterCommonConfig(v, flags)
		require.NoError(t, err)
		cfg, err := buildHunterConfigChecked(genericHunterConfigSpec(""), common)
		require.NoError(t, err)
		require.Equal(t, "reliable", cfg.Packets.DeliveryProfile)
		require.Equal(t, want, cfg.PacketDestinationAccess)
	}
	loadEventSpoolAgeYAML(t, v, reliablePacketSpoolYAML)
	check(destinationaccess.Intent{Mode: destinationaccess.Enabled})
	loadEventSpoolAgeYAML(t, v, reliablePacketSpoolYAML+"  destination_access: blocked\n")
	check(destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true})
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "enabled")
	check(destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true})
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "SECRET")
	require.NoError(t, flags.Set("destination-access", "blocked"))
	check(destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true})
	require.NoError(t, flags.Set("destination-access", "SECRET"))
	_, err := resolveHunterCommonConfig(v, flags)
	require.ErrorContains(t, err, "hunter.destination_access")
	require.NotContains(t, err.Error(), "SECRET")
}

func TestHunterPacketDestinationAccessInheritedAndProjectsEveryProtocol(t *testing.T) {
	flag := HuntCmd.PersistentFlags().Lookup("destination-access")
	require.NotNil(t, flag)
	require.Equal(t, "enabled", flag.DefValue)
	for _, cmd := range []*cobra.Command{dnsHuntCmd, tlsHuntCmd, httpHuntCmd, emailHuntCmd, voipHuntCmd, radiusHuntCmd} {
		require.Same(t, flag, cmd.InheritedFlags().Lookup("destination-access"), cmd.Name())
	}
	flags := installCommonConfigFixture(t)
	flags.String("destination-access", "enabled", "")
	require.NoError(t, flags.Set("destination-access", "blocked"))
	common, err := resolveHunterCommonConfig(viper.GetViper(), flags)
	require.NoError(t, err)
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		cfg, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""), common)
		require.NoError(t, err, protocol)
		require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, cfg.PacketDestinationAccess, protocol)
	}
}

func TestHunterPacketDestinationAccessInvalidOrIneffectivePrecedesDebug(t *testing.T) {
	for _, value := range []string{"null", "false", "42", "[]", "{}", "SECRET", "enabled", "blocked"} {
		t.Run(value, func(t *testing.T) {
			flags := installCommonConfigFixture(t)
			flags.String("destination-access", "enabled", "")
			root := filepath.Join(t.TempDir(), "not-created")
			loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  destination_access: "+value+"\n  insecure: true\n  processor_addr: receiver:55555\n  events:\n    spool:\n      dir: "+filepath.Join(root, "events")+"\n  disk_buffer:\n    dir: "+filepath.Join(root, "overflow")+"\n  debug_listen: invalid-debug-listen\n")
			err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
			require.Error(t, err)
			if value == "enabled" || value == "blocked" {
				require.ErrorContains(t, err, "explicit packet destination access requires")
			} else {
				require.ErrorContains(t, err, "hunter.destination_access")
			}
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "debug")
			require.NoDirExists(t, root)
		})
	}
}
