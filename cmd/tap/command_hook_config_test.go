//go:build tap || all

package tap

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func clearTapCommandHookTestEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{tapCommandTimeoutSetting.Environment, tapCommandConcurrencySetting.Environment} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
}

func TestTapCommandHookLimitsPrecedence(t *testing.T) {
	clearTapCommandHookTestEnvironment(t)
	v := viper.New()
	v.SetConfigType("yaml")
	v.SetEnvPrefix("OTHER")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	t.Setenv("OTHER_TAP_COMMAND_TIMEOUT", "90s")
	t.Setenv("OTHER_TAP_COMMAND_CONCURRENCY", "99")

	cmd := &cobra.Command{Use: "tap"}
	registerTapCommandHookLimitFlags(cmd)
	flags := cmd.PersistentFlags()
	for _, setting := range [][2]string{
		{tapCommandTimeoutSetting.Key, tapCommandTimeoutSetting.Flag},
		{tapCommandConcurrencySetting.Key, tapCommandConcurrencySetting.Flag},
	} {
		require.NoError(t, v.BindPFlag(setting[0], flags.Lookup(setting[1])))
	}

	assertLimits := func(timeout time.Duration, concurrency int) {
		t.Helper()
		limits, err := resolveTapCommandHookLimits(v, flags)
		require.NoError(t, err)
		require.Equal(t, tapCommandHookLimits{timeout: timeout, concurrency: concurrency}, limits)
	}

	assertLimits(30*time.Second, 10)
	require.NoError(t, v.ReadConfig(strings.NewReader("tap: {command_timeout: 2s, command_concurrency: 3}")))
	assertLimits(2*time.Second, 3)
	t.Setenv(tapCommandTimeoutSetting.Environment, "4s")
	t.Setenv(tapCommandConcurrencySetting.Environment, "5")
	assertLimits(4*time.Second, 5)
	require.NoError(t, flags.Parse([]string{"--command-timeout=6s", "--command-concurrency=7"}))
	assertLimits(6*time.Second, 7)
	require.NoError(t, flags.Parse([]string{"--command-timeout=0", "--command-concurrency=0"}))
	assertLimits(30*time.Second, 10)
}

func TestTapCommandHookLimitsConfigValues(t *testing.T) {
	clearTapCommandHookTestEnvironment(t)
	for _, tc := range []struct {
		name      string
		yaml      string
		key       string
		discarded string
	}{
		{name: "zero uses defaults", yaml: "{command_timeout: '0', command_concurrency: 0}"},
		{name: "negative duration", yaml: "{command_timeout: '-10s'}", key: tapCommandTimeoutSetting.Key, discarded: "-10s"},
		{name: "malformed duration", yaml: "{command_timeout: 'PRIVATE-value'}", key: tapCommandTimeoutSetting.Key, discarded: "PRIVATE-value"},
		{name: "duration overflow", yaml: "{command_timeout: '" + durationfixture.Overflow() + "'}", key: tapCommandTimeoutSetting.Key, discarded: durationfixture.Overflow()},
		{name: "duration underflow", yaml: "{command_timeout: '0.1ns'}", key: tapCommandTimeoutSetting.Key, discarded: "0.1ns"},
		{name: "nonstring duration", yaml: "{command_timeout: 20}", key: tapCommandTimeoutSetting.Key, discarded: "20"},
		{name: "null duration", yaml: "{command_timeout: null}", key: tapCommandTimeoutSetting.Key, discarded: "null"},
		{name: "negative concurrency", yaml: "{command_concurrency: -7}", key: tapCommandConcurrencySetting.Key, discarded: "-7"},
		{name: "fractional concurrency", yaml: "{command_concurrency: 7.5}", key: tapCommandConcurrencySetting.Key, discarded: "7.5"},
		{name: "boolean concurrency", yaml: "{command_concurrency: true}", key: tapCommandConcurrencySetting.Key, discarded: "true"},
		{name: "concurrency overflow", yaml: "{command_concurrency: '9223372036854775808'}", key: tapCommandConcurrencySetting.Key, discarded: "9223372036854775808"},
		{name: "null concurrency", yaml: "{command_concurrency: null}", key: tapCommandConcurrencySetting.Key, discarded: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("tap: "+tc.yaml)))
			limits, err := resolveTapCommandHookLimits(v, nil)
			if tc.key == "" {
				require.NoError(t, err)
				require.Equal(t, tapCommandHookLimits{timeout: 30 * time.Second, concurrency: 10}, limits)
				return
			}
			require.ErrorContains(t, err, tc.key)
			require.NotContains(t, err.Error(), tc.discarded)
		})
	}
}

func TestTapCommandHookLimitsInheritedCLIError(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			flags := TapCmd.PersistentFlags()
			err := flags.Set(tapCommandConcurrencySetting.Flag, "PRIVATE-value")
			require.Error(t, err)
			err = cmd.FlagErrorFunc()(cmd, err)
			require.ErrorContains(t, err, tapCommandConcurrencySetting.Key)
			require.NotContains(t, err.Error(), "PRIVATE-value")
		})
	}
}

func TestTapCommandHookLimitsValidateBeforeDebugStartup(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			clearTapCommandHookTestEnvironment(t)
			tapAutoRotatePreflightFixture(t, cmd, "tap: {insecure: true, debug_listen: '0.0.0.0:0'}")
			t.Setenv(tapCommandTimeoutSetting.Environment, "PRIVATE-value")
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, tapCommandTimeoutSetting.Key)
			require.NotContains(t, err.Error(), "PRIVATE-value")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestTapCommandHookLimitsUsePreparedValues(t *testing.T) {
	clearTapCommandHookTestEnvironment(t)
	cmd := &cobra.Command{Use: "dns"}
	tapAutoRotatePreflightFixture(t, cmd, "tap: {command_timeout: 9s, command_concurrency: 8}")
	require.NoError(t, prepareTapCommandHookLimits(cmd))
	t.Setenv(tapCommandTimeoutSetting.Environment, "PRIVATE-value")
	t.Setenv(tapCommandConcurrencySetting.Environment, "PRIVATE-value")
	limits, err := tapCommandHookLimitsForCommand(cmd)
	require.NoError(t, err)
	require.Equal(t, tapCommandHookLimits{timeout: 9 * time.Second, concurrency: 8}, limits)
}
