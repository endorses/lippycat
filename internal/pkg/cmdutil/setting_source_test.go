package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestCountAndUint64SourceFollowSelectedValue(t *testing.T) {
	for _, wide := range []bool{false, true} {
		t.Run(map[bool]string{false: "int", true: "uint64"}[wide], func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			flags := pflag.NewFlagSet("source", pflag.ContinueOnError)
			setting := CountSetting{Key: "hunter.count", Flag: "count", Environment: "LIPPYCAT_TEST_SOURCE_COUNT", Default: 7}
			unsigned := Uint64Setting{Key: setting.Key, Flag: setting.Flag, Environment: setting.Environment, Default: 7}
			t.Setenv(setting.Environment, "")
			require.NoError(t, os.Unsetenv(setting.Environment))
			if wide {
				var n uint64
				RegisterUint64CountFlag(flags, &n, unsigned, "", "")
			} else {
				var n int
				RegisterCountFlag(flags, &n, setting, "", "")
			}
			require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
			check := func(want uint64, source SettingSource) {
				t.Helper()
				if wide {
					got, from, err := unsigned.ResolveWithSource(v, flags)
					require.NoError(t, err)
					require.Equal(t, want, got)
					require.Equal(t, source, from)
					old, e := unsigned.Resolve(v, flags)
					require.NoError(t, e)
					require.Equal(t, got, old)
				} else {
					got, from, err := setting.ResolveWithSource(v, flags)
					require.NoError(t, err)
					require.Equal(t, int(want), got)
					require.Equal(t, source, from)
					old, e := setting.Resolve(v, flags)
					require.NoError(t, e)
					require.Equal(t, got, old)
				}
			}
			check(7, SourceDefault)
			require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  count: 0\n")))
			check(0, SourceViper)
			t.Setenv(setting.Environment, "9")
			check(9, SourceEnvironment)
			require.NoError(t, flags.Set(setting.Flag, "0"))
			check(0, SourceFlag)
			t.Setenv(setting.Environment, "credential-do-not-echo")
			check(0, SourceFlag)
			flags.Lookup(setting.Flag).Changed = false
			if wide {
				_, source, err := unsigned.ResolveWithSource(v, flags)
				require.Equal(t, SourceEnvironment, source)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "credential-do-not-echo")
			} else {
				_, source, err := setting.ResolveWithSource(v, flags)
				require.Equal(t, SourceEnvironment, source)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "credential-do-not-echo")
			}
		})
	}
}
func TestSettingSourceDoesNotGuessProgrammaticDefaults(t *testing.T) {
	for _, set := range []func(*viper.Viper){func(v *viper.Viper) { v.Set("count", 7) }, func(v *viper.Viper) { v.SetDefault("count", 7) }} {
		v := viper.New()
		set(v)
		got, source, err := (CountSetting{Key: "count", Default: 7}).ResolveWithSource(v, nil)
		require.NoError(t, err)
		require.Equal(t, 7, got)
		require.Equal(t, SourceViper, source)
	}
}
func TestBooleanSourceUsesStrictAuthoritativeSelection(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	s := BoolSetting{Key: "hunter.disk_buffer.enabled", Flag: "disk-buffer", Environment: "LIPPYCAT_TEST_SOURCE_BOOL"}
	t.Setenv(s.Environment, "")
	require.NoError(t, os.Unsetenv(s.Environment))
	flags := pflag.NewFlagSet("bool", pflag.ContinueOnError)
	var b bool
	RegisterBoolFlag(flags, &b, s, "", "")
	require.NoError(t, v.BindPFlag(s.Key, flags.Lookup(s.Flag)))
	check := func(want bool, source SettingSource) {
		t.Helper()
		got, from, err := s.ResolveWithSource(v, flags)
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.Equal(t, source, from)
		old, e := s.Resolve(v, flags)
		require.NoError(t, e)
		require.Equal(t, old, got)
	}
	check(false, SourceDefault)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  disk_buffer:\n    enabled: true\n")))
	check(true, SourceViper)
	t.Setenv(s.Environment, "false")
	check(false, SourceEnvironment)
	require.NoError(t, flags.Set(s.Flag, "true"))
	check(true, SourceFlag)
}
func TestCountSourcesPreserveSelectedNullFailure(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  count: null\n")))
	_, _, err := (CountSetting{Key: "hunter.count", Default: 7}).ResolveWithSource(v, nil)
	require.Error(t, err)
	_, _, err = (Uint64Setting{Key: "hunter.count", Default: 7}).ResolveWithSource(v, nil)
	require.Error(t, err)
}

func TestNumericSourceDoesNotMistakeFilePresenceForWinningOrigin(t *testing.T) {
	for _, wide := range []bool{false, true} {
		t.Run(map[bool]string{false: "int", true: "uint64"}[wide], func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("count: 7\n")))
			v.Set("count", 99)
			if wide {
				value, source, err := (Uint64Setting{Key: "count"}).ResolveWithSource(v, nil)
				require.NoError(t, err)
				require.Equal(t, uint64(99), value)
				require.Equal(t, SourceViper, source)
			} else {
				value, source, err := (CountSetting{Key: "count"}).ResolveWithSource(v, nil)
				require.NoError(t, err)
				require.Equal(t, 99, value)
				require.Equal(t, SourceViper, source)
			}
		})
	}
}
func TestBooleanReadConfigOverrideSourceRemainsUncertain(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  disk_buffer:\n    enabled: true\n")))
	v.Set("hunter.disk_buffer.enabled", false)
	value, source, err := (BoolSetting{Key: "hunter.disk_buffer.enabled"}).ResolveWithSource(v, nil)
	require.NoError(t, err)
	require.False(t, value)
	require.Equal(t, SourceViper, source)
}

func TestBooleanSourceConfigurationRequiresUsedImmutableSnapshot(t *testing.T) {
	v := viper.New()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("hunter:\n  disk_buffer:\n    enabled: true\n"), 0600))
	require.NoError(t, LoadConfigFile(v, path))
	// The existing security resolver deliberately uses the validated file
	// snapshot here. SourceConfiguration is justified by that actual selection.
	v.Set("hunter.disk_buffer.enabled", false)
	value, source, err := (BoolSetting{Key: "hunter.disk_buffer.enabled"}).ResolveWithSource(v, nil)
	require.NoError(t, err)
	require.True(t, value)
	require.Equal(t, SourceConfiguration, source)
}
