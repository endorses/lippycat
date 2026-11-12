package cmdutil

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func finiteCountFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet, Uint64Setting) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("finite", pflag.ContinueOnError)
	setting := Uint64Setting{Key: "hunter.offline.repeat_count", Flag: "replay-count", Environment: "LIPPYCAT_TEST_FINITE_COUNT", Default: 1}
	var value uint64
	RegisterUint64CountFlag(flags, &value, setting, "", "")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	return v, flags, setting
}

func TestOfflinePassCountPreservesOmissionAndExplicitLiveRefusal(t *testing.T) {
	v, flags, setting := finiteCountFixture(t)
	count, err := ResolveOfflinePassCount(v, flags, setting, false)
	require.NoError(t, err)
	require.Nil(t, count)
	count, err = ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.Nil(t, count, "omission retains the owner's one-pass default")
	require.NoError(t, flags.Set("replay-count", "1"))
	_, err = ResolveOfflinePassCount(v, flags, setting, false)
	require.ErrorContains(t, err, "requires offline files")
}

func TestOfflinePassCountPrecedenceAndFreshValues(t *testing.T) {
	v, flags, setting := finiteCountFixture(t)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    repeat_count: 2\n")))
	count, err := ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.EqualValues(t, 2, *count)
	t.Setenv(setting.Environment, "3")
	count, err = ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.EqualValues(t, 3, *count)
	require.NoError(t, flags.Set("replay-count", "4"))
	t.Setenv(setting.Environment, "malformed")
	count, err = ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.EqualValues(t, 4, *count)
	*count = 999
	count, err = ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.EqualValues(t, 4, *count)
}

func TestOfflinePassCountRejectsMalformedNativeAndEnvironmentValues(t *testing.T) {
	for _, raw := range []string{"0", "-1", "+1", "unlimited", "", "1.5", "true", "null", "[]", "{}", "4294967296"} {
		for _, layer := range []string{"configuration", "environment"} {
			t.Run(layer+"/"+raw, func(t *testing.T) {
				v, flags, setting := finiteCountFixture(t)
				if layer == "configuration" {
					if raw == "+1" {
						raw = `"+1"` // Preserve a textual sign instead of YAML's native integer.
					}
					v.SetConfigType("yaml")
					require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    repeat_count: "+raw+"\n")))
				} else {
					t.Setenv(setting.Environment, raw)
				}
				_, err := ResolveOfflinePassCount(v, flags, setting, true)
				require.Error(t, err)
				require.Contains(t, err.Error(), setting.Key)
			})
		}
	}
	for _, value := range []any{float64(2), true, []uint32{2}, map[string]any{"count": 2}} {
		v, flags, setting := finiteCountFixture(t)
		v.Set(setting.Key, value)
		_, err := ResolveOfflinePassCount(v, flags, setting, true)
		require.Error(t, err)
	}
}

func TestOfflinePassCountCLIUsesDecimalSpellingAndRange(t *testing.T) {
	for _, value := range []string{"-1", "+1", "0x10", "unlimited", "1.0", ""} {
		_, flags, _ := finiteCountFixture(t)
		require.Error(t, flags.Set("replay-count", value))
	}
	for _, value := range []string{"0", "4294967296"} {
		v, flags, setting := finiteCountFixture(t)
		require.NoError(t, flags.Set("replay-count", value))
		_, err := ResolveOfflinePassCount(v, flags, setting, true)
		require.Error(t, err)
	}
	v, flags, setting := finiteCountFixture(t)
	require.NoError(t, flags.Set("replay-count", "4294967295"))
	count, err := ResolveOfflinePassCount(v, flags, setting, true)
	require.NoError(t, err)
	require.EqualValues(t, uint32(4294967295), *count)
}
