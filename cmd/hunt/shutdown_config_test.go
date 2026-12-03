//go:build hunter || all

package hunt

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func clearShutdownEnvironment(t *testing.T) {
	t.Helper()
	for _, s := range []cmdutil.CountSetting{hunterconfig.ShutdownDrainTimeoutSetting, hunterconfig.ShutdownTimeoutSetting} {
		t.Setenv(s.Environment, "")
		require.NoError(t, os.Unsetenv(s.Environment))
	}
}

func shutdownPreflightFixture(t *testing.T, protocol string) *hunterPreflightFixture {
	t.Helper()
	clearShutdownEnvironment(t)
	f := newHunterPreflightFixture(t, protocol)
	registerHunterShutdownFlags(eventPolicyFlags)
	require.NoError(t, bindHunterShutdownSettings(viper.GetViper(), eventPolicyFlags))
	f.command.PersistentFlags().AddFlagSet(eventPolicyFlags)
	installHunterShutdownFlagErrors(f.command)
	return f
}

func TestHunterShutdownPersistentFlagsReachEveryCheckedProtocol(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			f := shutdownPreflightFixture(t, protocol)
			setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownDrainTimeoutSetting.Key, 7)
			setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownTimeoutSetting.Key, 14)
			f.load(t)
			t.Setenv(hunterconfig.ShutdownDrainTimeoutSetting.Environment, "8")
			t.Setenv(hunterconfig.ShutdownTimeoutSetting.Environment, "16")
			f.command.SetArgs([]string{"--shutdown-drain-timeout-ms=009", "--shutdown-timeout-ms=18"})
			require.NoError(t, f.command.Execute())
			require.Equal(t, 1, f.runtimeEntered)
			require.Equal(t, 9*time.Millisecond, f.effective.ShutdownDrainTimeout)
			require.Equal(t, 18*time.Millisecond, f.effective.ShutdownTimeout)
			resources, err := hunterconfig.Resolve(viper.GetViper(), eventPolicyFlags)
			require.NoError(t, err)
			require.Equal(t, resources.Shutdown.DrainTimeout, f.effective.ShutdownDrainTimeout)
			require.Equal(t, resources.Shutdown.Timeout, f.effective.ShutdownTimeout)
			f.assertNoStores(t)
		})
	}
	for _, command := range []*cobra.Command{dnsHuntCmd, tlsHuntCmd, httpHuntCmd, emailHuntCmd, voipHuntCmd, radiusHuntCmd} {
		for _, name := range []string{"shutdown-drain-timeout-ms", "shutdown-timeout-ms"} {
			require.Same(t, HuntCmd.PersistentFlags().Lookup(name), command.InheritedFlags().Lookup(name), command.Name())
		}
	}
}

func TestHunterShutdownSelectedFileAndEnvironmentAtPreflight(t *testing.T) {
	for _, layer := range []string{"file", "environment"} {
		t.Run(layer, func(t *testing.T) {
			f := shutdownPreflightFixture(t, "generic")
			setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownDrainTimeoutSetting.Key, 7)
			setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownTimeoutSetting.Key, 14)
			drain, total := 7*time.Millisecond, 14*time.Millisecond
			if layer == "environment" {
				t.Setenv("LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS", "8")
				t.Setenv("LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS", "16")
				drain, total = 8*time.Millisecond, 16*time.Millisecond
			}
			f.load(t)
			f.command.SetArgs([]string{})
			require.NoError(t, f.command.Execute())
			require.Equal(t, drain, f.effective.ShutdownDrainTimeout)
			require.Equal(t, total, f.effective.ShutdownTimeout)
			f.assertNoStores(t)
		})
	}
}

func TestHunterShutdownDefaultsAndInvalidValuesBeforeDebugOrRuntime(t *testing.T) {
	f := shutdownPreflightFixture(t, "generic")
	f.load(t)
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	require.Equal(t, 5*time.Second, f.effective.ShutdownDrainTimeout)
	require.Equal(t, 10*time.Second, f.effective.ShutdownTimeout)
	for _, value := range []any{0, -1, 1.5, true, nil, []any{"SECRET"}, "SECRET", "18446744073709551615"} {
		t.Run("invalid", func(t *testing.T) {
			f := shutdownPreflightFixture(t, "generic")
			setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownDrainTimeoutSetting.Key, value)
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.ErrorContains(t, err, hunterconfig.ShutdownDrainTimeoutSetting.Key)
			require.NotContains(t, err.Error(), "SECRET")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterShutdownMalformedCLIIsSanitized(t *testing.T) {
	for _, flag := range []string{"shutdown-drain-timeout-ms", "shutdown-timeout-ms"} {
		for _, raw := range []string{"0", "-1", "+1", "SECRET", "1ms", "1.5", "18446744073709551616"} {
			command := &cobra.Command{Use: "hunt-test", SilenceErrors: true, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { t.Error("invalid flag reached runtime"); return nil }}
			registerHunterShutdownFlags(command.PersistentFlags())
			installHunterShutdownFlagErrors(command)
			command.SetArgs([]string{"--" + flag + "=" + raw})
			err := command.Execute()
			require.ErrorContains(t, err, "hunter.shutdown")
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "invalid argument")
		}
	}
}

func TestHunterShutdownPreservesEarlierSecurityAndFragmentPreflightPriority(t *testing.T) {
	for _, earlier := range []struct {
		key   string
		value any
	}{{"hunter.insecure", "SECRET-invalid"}, {"ipv4_defrag.max_datagrams", 0}} {
		f := shutdownPreflightFixture(t, "generic")
		setHunterPreflightLeaf(f.settings, earlier.key, earlier.value)
		setHunterPreflightLeaf(f.settings, hunterconfig.ShutdownDrainTimeoutSetting.Key, 0)
		f.load(t)
		f.command.SetArgs(nil)
		err := f.command.Execute()
		require.ErrorContains(t, err, earlier.key)
		require.NotContains(t, err.Error(), "SECRET")
		f.assertNoStores(t)
	}
}

func TestHunterShutdownHelpHasExplicitUnitsAndDefaults(t *testing.T) {
	var output bytes.Buffer
	command := &cobra.Command{Use: "hunt-test", RunE: func(*cobra.Command, []string) error { return nil }}
	registerHunterShutdownFlags(command.PersistentFlags())
	command.SetOut(&output)
	require.NoError(t, command.Help())
	require.Contains(t, output.String(), "--shutdown-drain-timeout-ms int")
	require.Contains(t, output.String(), "--shutdown-timeout-ms int")
	require.Contains(t, output.String(), "milliseconds (default 5000)")
	require.Contains(t, output.String(), "milliseconds (default 10000)")
}
