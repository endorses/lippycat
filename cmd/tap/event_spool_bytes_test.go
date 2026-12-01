//go:build tap || all

package tap

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapEventSpoolBytesReachesUpstreamWithExplicitPrecedence(t *testing.T) {
	setting := tapEventSpoolBytesSetting
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	flags := TapCmd.PersistentFlags()
	flag := flags.Lookup(setting.Flag)
	saved, changed := flag.Value.String(), flag.Changed
	previous := *viper.GetViper()
	t.Cleanup(func() {
		*viper.GetViper() = previous
		require.NoError(t, flag.Value.Set(saved))
		flag.Changed = changed
	})
	viper.Reset()
	flag.Changed = false
	require.NoError(t, flag.Value.Set(flag.DefValue))
	require.Equal(t, "1073741824", flag.DefValue)
	require.Equal(t, "uint64", flag.Value.Type())
	v := viper.GetViper()
	v.AutomaticEnv()
	require.NoError(t, v.BindPFlag(setting.Key, flag))
	require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
	v.SetDefault("tap.forward_mode", "events")
	v.SetDefault("tap.events.delivery_profile", "memory-only")
	v.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
	v.SetDefault("tap.events.ingress.profile", "memory-only")
	v.SetDefault("tap.events.ingress.max_batch_bytes", 4<<20)
	apply := func(want uint64) {
		t.Helper()
		var config processor.Config
		require.NoError(t, applyTapEventTransportConfig(&config, nil))
		require.Equal(t, want, config.UpstreamEventSpoolMaxBytes)
	}
	write := func(yaml string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES", "1")
	t.Setenv("LIPPYCAT_EVENTS_SPOOL_MAX_BYTES", "2")
	t.Setenv("TAP.EVENTS.SPOOL.MAX_BYTES", "3")
	apply(1 << 30)
	for _, tc := range []struct {
		yaml string
		want uint64
	}{{"0", 0}, {"18446744073709551615", math.MaxUint64}, {"19", 19}} {
		write("tap:\n  events:\n    spool:\n      max_bytes: " + tc.yaml + "\n")
		apply(tc.want)
	}
	t.Setenv(setting.Environment, "0")
	apply(0)
	t.Setenv(setting.Environment, "18446744073709551615")
	apply(math.MaxUint64)
	for _, invalid := range []string{"", "-1", "1.5", "0x10", "18446744073709551616", "SECRET"} {
		t.Setenv(setting.Environment, invalid)
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	for _, invalid := range []string{"0x10", "+1", "SECRET"} {
		err := flags.Set(setting.Flag, invalid)
		require.Error(t, err)
		err = TapCmd.FlagErrorFunc()(TapCmd, err)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), invalid)
		require.False(t, flag.Changed)
	}
	require.NoError(t, flags.Set(setting.Flag, "010"))
	apply(10)
	require.NoError(t, flags.Set(setting.Flag, "0"))
	apply(0)
	flag.Changed = false
	require.NoError(t, os.Unsetenv(setting.Environment))
	for _, invalid := range []string{"true", "-1", "0.5", "null", "[]", "{}", "SECRET", "18446744073709551616"} {
		write("tap:\n  events:\n    spool:\n      max_bytes: " + invalid + "\n")
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	write("tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  events:\n    spool:\n      max_bytes: null\n")
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	err := TapCmd.PersistentPreRunE(TapCmd, nil)
	require.ErrorContains(t, err, setting.Key)
	require.NotContains(t, err.Error(), "debug")
}
