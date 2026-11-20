package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func packetDestinationAccessFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS"))
	flags := pflag.NewFlagSet("packet-access", pflag.ContinueOnError)
	flags.String("destination-access", "enabled", "")
	v := viper.New()
	require.NoError(t, v.BindPFlag("hunter.destination_access", flags.Lookup("destination-access")))
	return v, flags
}

func loadPacketAccessFile(t *testing.T, v *viper.Viper, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
	require.NoError(t, LoadConfigFile(v, path))
	return path
}

func TestPacketDestinationAccessPresencePriorityAndSelectedSnapshot(t *testing.T) {
	v, flags := packetDestinationAccessFixture(t)
	check := func(mode destinationaccess.Mode, explicit bool) {
		t.Helper()
		got, err := ResolvePacketDestinationAccess(v, flags, "hunter")
		require.NoError(t, err)
		require.Equal(t, destinationaccess.Intent{Mode: mode, Explicit: explicit}, got)
	}
	check(destinationaccess.Enabled, false)
	v.SetDefault("hunter.destination_access", "enabled")
	check(destinationaccess.Enabled, false)
	path := loadPacketAccessFile(t, v, "hunter:\n  destination_access: blocked\n")
	check(destinationaccess.Blocked, true)
	require.NoError(t, os.WriteFile(path, []byte("hunter:\n  destination_access: enabled\n"), 0600))
	check(destinationaccess.Blocked, true)
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "enabled")
	check(destinationaccess.Enabled, true)
	t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "SECRET")
	require.NoError(t, flags.Set("destination-access", "blocked"))
	check(destinationaccess.Blocked, true)
	require.NoError(t, flags.Set("destination-access", "enabled"))
	check(destinationaccess.Enabled, true)
}

func TestPacketDestinationAccessRejectsMalformedSelectedSources(t *testing.T) {
	for _, yaml := range []string{
		"hunter:\n  destination_access: null", "hunter:\n  destination_access: true", "hunter:\n  destination_access: 1", "hunter:\n  destination_access: []", "hunter:\n  destination_access: {}", "hunter:\n  destination_access: ''", "hunter:\n  destination_access: ENABLED", "hunter:\n  destination_access: ' enabled'", "hunter:\n  destination_access: SECRET", "hunter: null", "hunter: [SECRET]", "hunter: SECRET",
	} {
		t.Run(yaml, func(t *testing.T) {
			v, flags := packetDestinationAccessFixture(t)
			loadPacketAccessFile(t, v, yaml)
			_, err := ResolvePacketDestinationAccess(v, flags, "hunter")
			require.ErrorContains(t, err, "hunter.destination_access")
			require.NotContains(t, err.Error(), "SECRET")
			t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", "enabled")
			got, err := ResolvePacketDestinationAccess(v, flags, "hunter")
			require.NoError(t, err, "valid selected environment overrides malformed lower sources")
			require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, got)
		})
	}
	for _, value := range []string{"", "Enabled", " blocked", "blocked ", "false", "1", "SECRET", "enabled\x00"} {
		t.Run("text/"+value, func(t *testing.T) {
			v, flags := packetDestinationAccessFixture(t)
			if strings.ContainsRune(value, 0) {
				require.NoError(t, flags.Set("destination-access", value))
				_, err := ResolvePacketDestinationAccess(v, flags, "hunter")
				require.ErrorContains(t, err, "hunter.destination_access")
				return // The operating system forbids NUL bytes in environment values.
			}
			t.Setenv("LIPPYCAT_HUNTER_DESTINATION_ACCESS", value)
			_, err := ResolvePacketDestinationAccess(v, flags, "hunter")
			require.ErrorContains(t, err, "hunter.destination_access")
			require.NotContains(t, err.Error(), "SECRET")
			require.NoError(t, flags.Set("destination-access", "enabled"))
			got, err := ResolvePacketDestinationAccess(v, flags, "hunter")
			require.NoError(t, err)
			require.True(t, got.Explicit)
			require.NoError(t, flags.Set("destination-access", value))
			_, err = ResolvePacketDestinationAccess(v, flags, "hunter")
			require.ErrorContains(t, err, "hunter.destination_access")
		})
	}
}

func TestPacketDestinationAccessHasNoLegacyAliasesAndKeepsEventIntentSeparate(t *testing.T) {
	v, flags := packetDestinationAccessFixture(t)
	t.Setenv("DESTINATION_ACCESS", "blocked")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DESTINATION_ACCESS", "blocked")
	loadPacketAccessFile(t, v, "destination_access: blocked\nhunter:\n  packets:\n    destination_access: blocked\n  events:\n    destination_access: blocked\n")
	packet, err := ResolvePacketDestinationAccess(v, flags, "hunter")
	require.NoError(t, err)
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled}, packet)
	event, err := ResolveEventDestinationAccess(v, flags, "hunter")
	require.NoError(t, err)
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, event)
	v.Set("hunter.destination_access", "enabled")
	packet, err = ResolvePacketDestinationAccess(v, flags, "hunter")
	require.NoError(t, err)
	require.False(t, packet.Explicit, "untracked Viper overrides cannot supply administrative enable intent")
}
