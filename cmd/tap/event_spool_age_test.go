//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapEventSpoolAgeReachesUpstreamWithExplicitPrecedence(t *testing.T) {
	const env = "LIPPYCAT_TAP_EVENTS_SPOOL_MAX_AGE"
	const key = "tap.events.spool.max_age"
	t.Setenv(env, "")
	require.NoError(t, os.Unsetenv(env))
	flags := TapCmd.PersistentFlags()
	flag := flags.Lookup("event-spool-max-age")
	saved, changed := flag.Value.String(), flag.Changed
	previous := *viper.GetViper()
	t.Cleanup(func() {
		*viper.GetViper() = previous
		require.NoError(t, flag.Value.Set(saved))
		flag.Changed = changed
	})
	viper.Reset()
	flag.Changed = false
	v := viper.GetViper()
	v.AutomaticEnv()
	require.NoError(t, hunterconfig.TapEventSpoolAge.Bind(v, flags))
	// These existing transport defaults have role-prefixed Viper names.
	v.SetDefault("tap.forward_mode", "events")
	v.SetDefault("tap.events.delivery_profile", "memory-only")
	v.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
	v.SetDefault("tap.events.ingress.profile", "memory-only")
	v.SetDefault("tap.events.ingress.max_batch_bytes", 4<<20)
	apply := func(want time.Duration) {
		t.Helper()
		var config processor.Config
		require.NoError(t, applyTapEventTransportConfig(&config, nil))
		require.Equal(t, want, config.UpstreamEventSpoolMaxAge)
	}
	write := func(config string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(config), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	apply(24 * time.Hour)
	write("tap:\n  events:\n    spool:\n      max_age: 0\n")
	apply(0)
	t.Setenv("LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE", "8h")
	t.Setenv("TAP.EVENTS.SPOOL.MAX_AGE", "9h")
	write("tap:\n  events:\n    spool:\n      max_age: 3h\n")
	apply(3 * time.Hour)
	t.Setenv(env, "0")
	apply(0)
	t.Setenv(env, "1.5s")
	apply(1500 * time.Millisecond)
	for _, invalid := range []string{"", "-0", "1", "0.5ns", durationfixture.Overflow(), "SECRET"} {
		t.Setenv(env, invalid)
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	require.Equal(t, "duration", flag.Value.Type())
	for _, invalid := range []string{"0.1ns", "-0", "-1s"} {
		require.ErrorContains(t, flags.Set("event-spool-max-age", invalid), key)
		require.False(t, flag.Changed)
	}
	require.NoError(t, flags.Set("event-spool-max-age", "0"))
	apply(0)
	flag.Changed = false
	require.NoError(t, os.Unsetenv(env))
	for _, invalid := range []string{"true", "1", "0.0", "null", "-1s", "0.5ns", "SECRET"} {
		write("tap:\n  events:\n    spool:\n      max_age: " + invalid + "\n")
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	write("tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  events:\n    spool: null\n")
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	err := TapCmd.PersistentPreRunE(TapCmd, nil)
	require.ErrorContains(t, err, key)
	require.NotContains(t, err.Error(), "debug")
}
