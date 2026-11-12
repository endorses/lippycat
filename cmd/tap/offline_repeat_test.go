//go:build tap || all

package tap

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapRepeatFixture(t *testing.T) (string, *pflag.FlagSet) {
	t.Helper()
	path, flags := tapOfflineFixture(t)
	var count uint64
	cmdutil.RegisterUint64CountFlag(flags, &count, tapOfflinePassesSetting, "", "test replay count")
	t.Setenv(tapOfflinePassesSetting.Environment, "")
	require.NoError(t, os.Unsetenv(tapOfflinePassesSetting.Environment))
	return path, flags
}

func TestTapReplayCountProjectsEveryProtocolAndPrecedence(t *testing.T) {
	for _, layer := range []string{"omitted", "configuration", "environment", "flag"} {
		t.Run(layer, func(t *testing.T) {
			path, flags := tapRepeatFixture(t)
			require.NoError(t, flags.Set("read-file", path))
			want := uint32(2)
			if layer != "omitted" {
				viper.Set(tapOfflinePassesSetting.Key, 2)
			}
			if layer == "environment" {
				t.Setenv(tapOfflinePassesSetting.Environment, "3")
				want = 3
			}
			if layer == "flag" {
				viper.Set(tapOfflinePassesSetting.Key, "malformed lower configuration")
				t.Setenv(tapOfflinePassesSetting.Environment, "malformed lower environment")
				require.NoError(t, flags.Set("replay-count", "4"))
				want = 4
			}
			for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
				cfg, err := tapSourceConfigChecked(processor.Config{}, "udp", protocolcatalog.MustLookup(protocol))
				require.NoError(t, err, protocol)
				require.Equal(t, []string{path}, cfg.OfflineFiles)
				if layer == "omitted" {
					require.Nil(t, cfg.OfflinePasses)
					continue
				}
				require.NotNil(t, cfg.OfflinePasses)
				require.Equal(t, want, *cfg.OfflinePasses)
			}
		})
	}
}

func TestTapReplayCountNativeConfigurationIsStrict(t *testing.T) {
	for _, raw := range []string{"2", "0", "-1", "1.5", "null", "true", "[]", "{}", "4294967296"} {
		t.Run(raw, func(t *testing.T) {
			path, _ := tapRepeatFixture(t)
			config := filepath.Join(t.TempDir(), "settings.yaml")
			require.NoError(t, os.WriteFile(config, []byte(fmt.Sprintf("tap:\n  offline:\n    files: [%q]\n    repeat_count: %s\n", path, raw)), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), config))
			cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			if raw == "2" {
				require.NoError(t, err)
				require.NotNil(t, cfg.OfflinePasses)
				require.EqualValues(t, 2, *cfg.OfflinePasses)
			} else {
				require.ErrorContains(t, err, "repeat_count")
			}
		})
	}
}

func TestTapReplayCountCobraRejectsInvalidAndLiveBeforeSideEffects(t *testing.T) {
	for _, tc := range []struct {
		name, env, flag string
		value           any
		live            bool
	}{
		{name: "configuration zero", value: 0},
		{name: "environment malformed", env: "unlimited"},
		{name: "environment overflow", env: "4294967296"},
		{name: "flag zero", flag: "0"},
		{name: "flag negative", flag: "-1"},
		{name: "live configuration", value: 1, live: true},
		{name: "live environment", env: "1", live: true},
		{name: "live flag", flag: "1", live: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, flags := tapRepeatFixture(t)
			before := detector.GetDefaultIfInitialized()
			stores := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("tap.events.spool.dir", stores)
			viper.Set("tap.debug_listen", "0.0.0.0:0")
			if !tc.live {
				require.NoError(t, flags.Set("read-file", path))
			}
			args := []string{}
			switch {
			case tc.flag != "":
				args = []string{"--replay-count=" + tc.flag}
			case tc.env != "":
				t.Setenv(tapOfflinePassesSetting.Environment, tc.env)
			default:
				viper.Set(tapOfflinePassesSetting.Key, tc.value)
			}
			entered := false
			command := &cobra.Command{Use: "tap", SilenceErrors: true, SilenceUsage: true, PersistentPreRunE: TapCmd.PersistentPreRunE, RunE: func(*cobra.Command, []string) error { entered = true; return nil }}
			command.PersistentFlags().AddFlagSet(flags)
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)
			command.SetArgs(args)
			err := command.Execute()
			require.Error(t, err)
			if tc.flag != "-1" {
				require.ErrorContains(t, err, "repeat_count")
			}
			require.False(t, entered)
			require.Same(t, before, detector.GetDefaultIfInitialized())
			_, err = os.Stat(stores)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
