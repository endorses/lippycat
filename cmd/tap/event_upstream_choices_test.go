//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapEventUpstreamChoices(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	v := viper.GetViper()
	v.AutomaticEnv()
	v.SetDefault("tap.insecure", true)
	v.SetDefault("tap.debug_listen", "0.0.0.0:0")
	v.SetDefault("tap.events.ingress.profile", "memory-only")
	v.SetDefault("tap.events.spool.dir", "/unused/spool")
	settings := []cmdutil.StringSetting{tapForwardModeSetting, tapEventDeliverySetting, tapEventExhaustionSetting}
	flags := TapCmd.PersistentFlags()
	for _, setting := range settings {
		flag := flags.Lookup(setting.Flag)
		before, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() {
			require.NoError(t, flag.Value.Set(before))
			flag.Changed = changed
		})
		require.Equal(t, "string", flag.Value.Type())
		require.Equal(t, setting.Default, flag.DefValue)
		require.NoError(t, flag.Value.Set(flag.DefValue))
		flag.Changed = false
		require.NoError(t, v.BindPFlag(setting.Key, flag))
		require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		t.Setenv(strings.ToUpper(setting.Key), "unrelated")
	}
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	t.Setenv(tapEventFallbackSetting.Environment, "false")

	write := func(content string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	assertChoices := func(prepared *tapEventTransportSettings, mode, delivery, exhaustion string, fallback bool) {
		t.Helper()
		var config processor.Config
		require.NoError(t, applyTapEventTransportConfig(&config, prepared))
		require.Equal(t, mode, config.UpstreamForwardMode)
		require.Equal(t, delivery, config.UpstreamEventDeliveryProfile)
		require.Equal(t, exhaustion, config.UpstreamEventSpoolExhaustionPolicy)
		require.Equal(t, fallback, config.UpstreamEventFallbackToPackets)
	}
	assertChoices(nil, "packets", "reliable", "drop_oldest", false)
	write("tap:\n  forward_mode: EVENTS\n  events:\n    delivery_profile: MEMORY_ONLY\n    spool:\n      exhaustion_policy: DROP_NEW\n")
	assertChoices(nil, "events", "memory_only", "drop_new", false)
	t.Setenv(tapForwardModeSetting.Environment, "PACKETS")
	t.Setenv(tapEventDeliverySetting.Environment, "Reliable")
	t.Setenv(tapEventExhaustionSetting.Environment, "DROP_OLDEST")
	assertChoices(nil, "packets", "reliable", "drop_oldest", false)
	require.NoError(t, flags.Set(tapForwardModeSetting.Flag, "Events"))
	require.NoError(t, flags.Set(tapEventDeliverySetting.Flag, "Memory-Only"))
	require.NoError(t, flags.Set(tapEventExhaustionSetting.Flag, "Drop_New"))
	t.Setenv(tapEventFallbackSetting.Environment, "true")
	cmd := &cobra.Command{Use: "tap"}
	require.NoError(t, prepareTapEventTransport(cmd))
	prepared := tapPreparedEventTransport(cmd)
	require.NotNil(t, prepared)
	for _, setting := range settings {
		flags.Lookup(setting.Flag).Changed = false
	}
	t.Setenv(tapEventFallbackSetting.Environment, "false")
	assertChoices(prepared, "events", "memory_only", "drop_new", true)
	assertChoices(nil, "packets", "reliable", "drop_oldest", false)
	// A mode selected by the canonical environment also admits explicit fallback.
	t.Setenv(tapForwardModeSetting.Environment, "events")
	t.Setenv(tapEventFallbackSetting.Environment, "true")
	require.NoError(t, prepareTapEventTransport(cmd))
	assertChoices(tapPreparedEventTransport(cmd), "events", "reliable", "drop_oldest", true)

	for _, setting := range settings {
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	t.Setenv(tapEventFallbackSetting.Environment, "false")
	for _, setting := range settings {
		t.Run(setting.Flag, func(t *testing.T) {
			check := func() {
				t.Helper()
				err := TapCmd.PersistentPreRunE(TapCmd, nil)
				require.ErrorContains(t, err, setting.Key)
				require.NotContains(t, err.Error(), "SENSITIVE")
				require.NotContains(t, err.Error(), "debug")
				err = applyTapEventTransportConfig(&processor.Config{}, nil)
				require.ErrorContains(t, err, setting.Key)
				require.NotContains(t, err.Error(), "SENSITIVE")
			}
			for _, invalid := range []string{"", "SENSITIVE", " padded "} {
				t.Setenv(setting.Environment, invalid)
				check()
				require.NoError(t, flags.Set(setting.Flag, setting.Default))
				_, err := resolveTapEventTransportSettings()
				require.NoError(t, err)
				flags.Lookup(setting.Flag).Changed = false
			}
			require.NoError(t, os.Unsetenv(setting.Environment))
			require.NoError(t, flags.Set(setting.Flag, "SENSITIVE"))
			check()
			flags.Lookup(setting.Flag).Changed = false
			for _, invalid := range []string{"null", "true", "[]", "''", "SENSITIVE"} {
				parts := strings.Split(setting.Key, ".")
				text, indent := "tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n", "  "
				for _, part := range parts[1 : len(parts)-1] {
					text += indent + part + ":\n"
					indent += "  "
				}
				write(text + indent + parts[len(parts)-1] + ": " + invalid + "\n")
				check()
			}
			write("{}\n")
			require.NoError(t, flags.Lookup(setting.Flag).Value.Set(setting.Default))
		})
	}
	t.Setenv(tapEventExhaustionSetting.Environment, "drop-new")
	_, err := resolveTapEventTransportSettings()
	require.ErrorContains(t, err, tapEventExhaustionSetting.Key)
}
