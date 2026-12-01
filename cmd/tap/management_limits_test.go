//go:build tap || all

package tap

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapManagementLimitsPrecedence(t *testing.T) {
	for _, key := range []string{tapMaxHuntersSetting.Environment, tapMaxSubscribersSetting.Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("tap", pflag.ContinueOnError)
	registerTapManagementLimitFlags(flags)
	for _, setting := range [][2]string{
		{tapMaxHuntersSetting.Key, tapMaxHuntersSetting.Flag},
		{tapMaxSubscribersSetting.Key, tapMaxSubscribersSetting.Flag},
	} {
		require.NoError(t, v.BindPFlag(setting[0], flags.Lookup(setting[1])))
	}

	assertLimits := func(hunters, subscribers int) {
		t.Helper()
		limits, err := resolveTapManagementLimits(v, flags)
		require.NoError(t, err)
		require.Equal(t, tapManagementLimits{maxHunters: hunters, maxSubscribers: subscribers}, limits)
	}

	assertLimits(0, constants.DefaultMaxSubscribers)
	require.NoError(t, v.ReadConfig(strings.NewReader("tap: {max_hunters: 4, max_subscribers: 5}")))
	assertLimits(4, 5)
	t.Setenv(tapMaxHuntersSetting.Environment, "7")
	t.Setenv(tapMaxSubscribersSetting.Environment, "8")
	assertLimits(7, 8)
	require.NoError(t, flags.Parse([]string{"--max-hunters=0", "--max-subscribers=0"}))
	assertLimits(0, 0)

	for _, input := range []string{"-1", "+1", "0x10", "1.5", "9223372036854775808"} {
		for _, name := range []string{"max-hunters", "max-subscribers"} {
			require.Error(t, flags.Set(name, input))
		}
	}
}

func TestTapManagementLimitsRejectInvalidBeforeDebugStartup(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			tapAutoRotatePreflightFixture(t, cmd, "tap: {insecure: true, debug_listen: '0.0.0.0:0'}")
			t.Setenv(tapMaxHuntersSetting.Environment, "4")
			t.Setenv(tapMaxSubscribersSetting.Environment, "-1")
			require.ErrorContains(t, TapCmd.PersistentPreRunE(cmd, nil), tapMaxSubscribersSetting.Key)
		})
	}
}

func TestTapManagementLimitsApplyPreparedValues(t *testing.T) {
	cmd := &cobra.Command{Use: "tap"}
	tapAutoRotatePreflightFixture(t, cmd, "tap: {max_hunters: 17, max_subscribers: 0}")
	for _, key := range []string{tapMaxHuntersSetting.Environment, tapMaxSubscribersSetting.Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	require.NoError(t, prepareTapManagementLimits(cmd))
	t.Setenv(tapMaxHuntersSetting.Environment, "100")
	t.Setenv(tapMaxSubscribersSetting.Environment, "100")
	config := processor.Config{}
	require.NoError(t, applyTapManagementLimits(cmd, &config))
	require.Equal(t, 17, config.MaxHunters)
	require.Zero(t, config.MaxSubscribers)
}
