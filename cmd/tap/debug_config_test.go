//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapDebugSettingsPreflight(t *testing.T) {
	const nonLoopback = "0.0.0.0:65536"
	const loopback = "127.0.0.1:65536"
	for _, tc := range []struct {
		name, yaml, want string
		env, flags       map[string]string
	}{
		{
			name: "numeric YAML access",
			yaml: "  debug_allow_non_loopback: 1\n",
			want: "tap.debug_allow_non_loopback must be true or false",
		},
		{
			name: "null YAML access",
			yaml: "  debug_allow_non_loopback: null\n",
			want: "tap.debug_allow_non_loopback must be true or false",
		},
		{
			name: "numeric YAML address",
			yaml: "  debug_listen: 6060\n",
			want: "tap.debug_listen must be a string",
		},
		{
			name: "null YAML address",
			yaml: "  debug_listen: null\n",
			want: "tap.debug_listen must be a string",
		},
		{
			name: "environment precedence over malformed address and true access",
			yaml: "  debug_listen: 6060\n  debug_allow_non_loopback: true\n",
			env:  map[string]string{tapDebugListenSetting.Environment: nonLoopback, tapDebugAccessSetting.Environment: "FALSE"},
			want: `debug listener "0.0.0.0:65536" is not loopback`,
		},
		{
			name:  "both explicit flags override environment and file",
			yaml:  "  debug_listen: 6060\n  debug_allow_non_loopback: 1\n",
			env:   map[string]string{tapDebugListenSetting.Environment: loopback, tapDebugAccessSetting.Environment: "true"},
			flags: map[string]string{tapDebugListenSetting.Flag: nonLoopback, tapDebugAccessSetting.Flag: "false"},
			want:  `debug listener "0.0.0.0:65536" is not loopback`,
		},
		{
			name: "loopback needs no opt-in",
			yaml: "  debug_listen: '127.0.0.1:65536'\n  debug_allow_non_loopback: false\n",
			want: "failed to start pprof listener on 127.0.0.1:65536",
		},
		{
			name: "legacy address remains subject to access policy",
			yaml: "  debug_allow_non_loopback: false\n",
			want: `debug listener "0.0.0.0:65536" is not loopback`,
		},
		{
			name: "explicit empty address selects legacy fallback",
			yaml: "  debug_listen: '127.0.0.1:65536'\n  debug_allow_non_loopback: true\n",
			env:  map[string]string{tapDebugListenSetting.Environment: ""},
			want: "failed to start pprof listener on 0.0.0.0:65536",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previousViper, previousFlags, previousContext := *viper.GetViper(), filterStoreFlags, TapCmd.Context()
			t.Cleanup(func() {
				*viper.GetViper(), filterStoreFlags = previousViper, previousFlags
				TapCmd.SetContext(previousContext)
			})
			*viper.GetViper() = *viper.New()
			filterStoreFlags = TapCmd.PersistentFlags()
			for _, name := range []string{tapDebugListenSetting.Flag, tapDebugAccessSetting.Flag} {
				flag := filterStoreFlags.Lookup(name)
				value, changed := flag.Value.String(), flag.Changed
				t.Cleanup(func() {
					require.NoError(t, flag.Value.Set(value))
					flag.Changed = changed
				})
				require.NoError(t, flag.Value.Set(flag.DefValue))
				flag.Changed = false
			}
			for _, key := range []string{tapDebugListenSetting.Environment, tapDebugAccessSetting.Environment} {
				t.Setenv(key, "")
				require.NoError(t, os.Unsetenv(key))
			}
			t.Setenv("LIPPYCAT_PRODUCTION", "false")
			// Out-of-range ports distinguish the selected address without binding.
			t.Setenv("LC_PPROF_ADDR", nonLoopback)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			for name, value := range tc.flags {
				require.NoError(t, filterStoreFlags.Set(name, value))
			}
			path := filepath.Join(t.TempDir(), "tap.yaml")
			require.NoError(t, os.WriteFile(path, []byte("tap:\n  insecure: true\n"+tc.yaml), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			require.ErrorContains(t, TapCmd.PersistentPreRunE(TapCmd, nil), tc.want)
		})
	}
}

func TestTapDebugAccessFlagRejectsNumericValues(t *testing.T) {
	flag := TapCmd.PersistentFlags().Lookup(tapDebugAccessSetting.Flag)
	value := flag.Value.String()
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(value)) })
	require.ErrorContains(t, flag.Value.Set("1"), "tap.debug_allow_non_loopback must be true or false")
	require.Equal(t, value, flag.Value.String())
}
