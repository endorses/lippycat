//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPCompletionDurationsSnapshotPrecedence(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	tapVoIPTestYAML(t, viper.GetViper(), "tap:\n  per_call_pcap: {grace_period: 23, closed_call_ttl: 32s}\n  voip: {sip_retry_window: 3m, sip_diversion_window: 6s}\n")
	cmd := &cobra.Command{}
	completionFlags := []string{"pcap-grace-period", "pcap-closed-call-ttl", "sip-retry-window", "sip-diversion-window"}
	for _, name := range completionFlags {
		cmd.Flags().Duration(name, 0, "")
	}
	read := func() processor.CallCompletionMonitorConfig {
		t.Helper()
		require.NoError(t, prepareTapVoIPCommand(cmd))
		config, err := tapVoIPCommandConfig(cmd)
		require.NoError(t, err)
		return config.Completion
	}
	selected := read()
	require.Equal(t, time.Duration(23), selected.GracePeriod)
	require.Equal(t, 32*time.Second, selected.ClosedCallTTL)
	require.Equal(t, 3*time.Minute, selected.RetryWindow)
	require.Equal(t, 6*time.Second, selected.DiversionWindow)
	t.Setenv("LIPPYCAT_TAP_PER_CALL_PCAP_GRACE_PERIOD", "5.5s")
	t.Setenv("LIPPYCAT_TAP_PER_CALL_PCAP_CLOSED_CALL_TTL", "77ns")
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_RETRY_WINDOW", "11s")
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_DIVERSION_WINDOW", "8s")
	selected = read()
	require.Equal(t, 5500*time.Millisecond, selected.GracePeriod)
	require.Equal(t, 77*time.Nanosecond, selected.ClosedCallTTL)
	require.Equal(t, 11*time.Second, selected.RetryWindow)
	require.Equal(t, 8*time.Second, selected.DiversionWindow)
	for _, name := range completionFlags {
		require.NoError(t, cmd.Flags().Set(name, "0"))
	}
	t.Setenv("LIPPYCAT_TAP_PER_CALL_PCAP_GRACE_PERIOD", "invalid")
	t.Setenv("LIPPYCAT_TAP_PER_CALL_PCAP_CLOSED_CALL_TTL", "")
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_RETRY_WINDOW", "invalid")
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_DIVERSION_WINDOW", "invalid")
	frozen, err := tapVoIPCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, selected, frozen.Completion)
	selected = read()
	require.Equal(t, effectiveTapVoIPGrace(0), selected.GracePeriod)
	require.Zero(t, selected.ClosedCallTTL)
	require.Zero(t, selected.RetryWindow)
	require.Zero(t, selected.DiversionWindow)
}

func TestTapVoIPCompletionDurationsLegacyQuotedNanoseconds(t *testing.T) {
	for _, test := range []struct {
		text string
		want time.Duration
	}{{"77", 77 * time.Nanosecond}, {"1.5", time.Nanosecond}, {"-2.5", -2 * time.Nanosecond}} {
		t.Run(test.text, func(t *testing.T) {
			v := viper.New()
			tapVoIPTestYAML(t, v, "tap:\n  voip: {sip_retry_window: '"+test.text+"'}\n")
			require.Equal(t, test.want, v.GetDuration("tap.voip.sip_retry_window"))
			selected, err := resolveTapVoIPCompletion(v, nil)
			require.NoError(t, err)
			require.Equal(t, test.want, selected.RetryWindow)
			t.Setenv("LIPPYCAT_TAP_VOIP_SIP_RETRY_WINDOW", test.text)
			_, err = resolveTapVoIPCompletion(v, nil)
			require.ErrorContains(t, err, "tap.voip.sip_retry_window")
		})
	}
}

func TestTapVoIPCompletionDurationsPreserveMonitorFallback(t *testing.T) {
	defaults := processor.DefaultCallCompletionMonitorConfig()
	v := viper.New()
	before, err := resolveTapVoIPCompletion(v, nil)
	require.NoError(t, err)
	require.Equal(t, defaults.GracePeriod, before.GracePeriod)
	require.Equal(t, defaults.ClosedCallTTL, before.ClosedCallTTL)
	require.Equal(t, defaults.RetryWindow, before.RetryWindow)
	require.Zero(t, before.DiversionWindow)
	for _, text := range []string{"0", "-1ns"} {
		flags := pflag.NewFlagSet("duration-test", pflag.ContinueOnError)
		for _, name := range []string{"pcap-grace-period", "pcap-closed-call-ttl", "sip-retry-window"} {
			flags.Duration(name, 0, "")
			require.NoError(t, flags.Set(name, text))
		}
		config, err := resolveTapVoIPCompletion(v, flags)
		require.NoError(t, err)
		processor.NewCallCompletionMonitor(&config, nil, nil)
		require.Equal(t, defaults.GracePeriod, config.GracePeriod)
		require.Equal(t, defaults.ClosedCallTTL, config.ClosedCallTTL)
		require.Equal(t, defaults.RetryWindow, config.RetryWindow)
		require.Zero(t, config.DiversionWindow)
	}
}

func TestTapVoIPCompletionDiversionWindowRejectsNegative(t *testing.T) {
	t.Setenv("LIPPYCAT_TAP_VOIP_SIP_DIVERSION_WINDOW", "-1s")
	_, err := resolveTapVoIPCompletion(viper.New(), nil)
	require.ErrorContains(t, err, "tap.voip.sip_diversion_window must be non-negative")
}

func TestTapVoIPCompletionDurationsRejectBeforeDebug(t *testing.T) {
	for _, setting := range []struct{ section, key, env string }{
		{"per_call_pcap", "closed_call_ttl", "LIPPYCAT_TAP_PER_CALL_PCAP_CLOSED_CALL_TTL"},
		{"per_call_pcap", "grace_period", "LIPPYCAT_TAP_PER_CALL_PCAP_GRACE_PERIOD"},
		{"voip", "sip_retry_window", "LIPPYCAT_TAP_VOIP_SIP_RETRY_WINDOW"},
		{"voip", "sip_diversion_window", "LIPPYCAT_TAP_VOIP_SIP_DIVERSION_WINDOW"},
	} {
		t.Run(setting.key, func(t *testing.T) {
			old, ctx := *viper.GetViper(), voipTapCmd.Context()
			t.Cleanup(func() { *viper.GetViper() = old; voipTapCmd.SetContext(ctx) })
			key := "tap." + setting.section + "." + setting.key
			for _, bad := range []string{"true", "1.5", "[]", "{}", "null", "18446744073709551615", "'999999999999999999999h'", "'12m1'", "'private-invalid-value'", "''"} {
				*viper.GetViper() = *viper.New()
				path := filepath.Join(t.TempDir(), "selected.yaml")
				body := "tap:\n  " + setting.section + ":\n    " + setting.key + ": " + bad + "\n"
				require.NoError(t, os.WriteFile(path, []byte(body), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
				err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
				require.ErrorContains(t, err, key)
				require.NotContains(t, err.Error(), "private-invalid-value")
				require.Equal(t, ctx, voipTapCmd.Context())
			}
			t.Setenv(setting.env, "")
			_, err := resolveTapVoIPCompletion(viper.New(), nil)
			require.ErrorContains(t, err, key)
			t.Setenv(setting.env, "4s")
			_, err = resolveTapVoIPCompletion(viper.GetViper(), nil)
			require.NoError(t, err, "valid environment selection overrides malformed YAML")
		})
	}
}
