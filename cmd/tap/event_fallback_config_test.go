//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	fixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapPacketFallbackSelectionAtRuntimeAndBeforeDebug(t *testing.T) {
	setting := tapEventFallbackSetting
	flags := TapCmd.PersistentFlags()
	flag := flags.Lookup(setting.Flag)
	previous := *viper.GetViper()
	saved, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		*viper.GetViper() = previous
		require.NoError(t, flag.Value.Set(saved))
		flag.Changed = changed
	})
	viper.Reset()
	v := viper.GetViper()
	v.AutomaticEnv()
	require.NoError(t, v.BindPFlag(setting.Key, flag))
	require.NoError(t, flag.Value.Set(flag.DefValue))
	flag.Changed = false
	require.Equal(t, "bool", flag.Value.Type())
	require.Equal(t, "false", flag.DefValue)
	require.Equal(t, "true", flag.NoOptDefVal)
	v.SetDefault("tap.forward_mode", "events")
	v.SetDefault("tap.events.delivery_profile", "memory-only")
	v.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
	v.SetDefault("tap.events.ingress.profile", "memory-only")
	v.SetDefault("tap.events.ingress.max_batch_bytes", 4<<20)
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	t.Setenv("TAP.EVENTS.FALLBACK_TO_PACKETS", "true")
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS", "true")
	apply := func(want bool) {
		t.Helper()
		var config processor.Config
		require.NoError(t, applyTapEventTransportConfig(&config, nil))
		require.Equal(t, want, config.UpstreamEventFallbackToPackets)
	}
	write := func(text string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	apply(false)
	write("tap:\n  events:\n    fallback_to_packets: true\n")
	apply(true)
	v.Set(setting.Key, false)
	apply(true) // The selected-file boolean is already owned.
	t.Setenv(setting.Environment, "FaLsE")
	apply(false)
	t.Setenv(setting.Environment, "TRUE")
	require.NoError(t, flags.Set(setting.Flag, "false"))
	apply(false)
	flag.Changed = false
	for _, invalid := range []string{"0", "t", "1", "SECRET"} {
		err := flags.Set(setting.Flag, invalid)
		require.Error(t, err)
		err = TapCmd.FlagErrorFunc()(TapCmd, err)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		require.False(t, flag.Changed)
	}
	for _, invalid := range []string{"", "t", "1", "SECRET"} {
		t.Setenv(setting.Environment, invalid)
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	require.NoError(t, os.Unsetenv(setting.Environment))
	for _, invalid := range []string{"null", "1", "[]", "{}", "SECRET"} {
		write("tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  events:\n    fallback_to_packets: " + invalid + "\n")
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug")
	}
}

func TestTapBoundEventAccessChecksSameFallbackAsRuntime(t *testing.T) {
	previous := *viper.GetViper()
	ctx := TapCmd.Context()
	t.Cleanup(func() {
		*viper.GetViper() = previous
		TapCmd.SetContext(ctx)
	})
	viper.Reset()
	v := viper.GetViper()
	trust, _ := fixture.Config(t)
	v.Set("tap.forward_mode", "packets")
	t.Setenv(tapForwardModeSetting.Environment, "events")
	v.Set("tap.processor_addr", "receiver:55555")
	v.Set(tapEventSpoolDirSetting.Key, "")
	t.Setenv(tapEventSpoolDirSetting.Environment, t.TempDir())
	t.Setenv("LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS", "enabled")
	v.Set("tap.events.destination_id", "receiver")
	v.Set("tap.events.trusted_cert", trust.TrustedCertFile)
	v.Set("tap.tls.cert_file", trust.TrustedCertFile)
	v.Set("tap.tls.key_file", trust.SigningKeyFile)
	v.Set(tapEventFallbackSetting.Key, true)
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	t.Setenv(tapEventFallbackSetting.Environment, "false")
	require.NoError(t, prepareTapEventTransport(TapCmd))
	t.Setenv(tapEventFallbackSetting.Environment, "true")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), "does not support packet fallback")
	t.Setenv(tapEventFallbackSetting.Environment, "false")
	t.Setenv(tapEventDeliverySetting.Environment, "memory-only")
	t.Setenv(tapEventSpoolDirSetting.Environment, "")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), "requires bound event forwarding")
	t.Setenv(tapEventSpoolDirSetting.Environment, t.TempDir())
	v.Set("tap.tls.key_file", "")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), "verified mutual TLS")
}
