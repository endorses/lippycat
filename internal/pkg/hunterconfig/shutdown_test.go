package hunterconfig

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func shutdownFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := resourcesViper(t)
	flags := pflag.NewFlagSet("shutdown", pflag.ContinueOnError)
	for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		var value int
		cmdutil.RegisterCountFlag(flags, &value, s, "", "test")
		require.NoError(t, v.BindPFlag(s.Key, flags.Lookup(s.Flag)))
		require.NoError(t, v.BindEnv(s.Key, s.Environment))
	}
	return v, flags
}

func TestShutdownResolutionDefaultsPrecedenceAndProvenance(t *testing.T) {
	v, flags := shutdownFixture(t)
	got, sources, err := ResolveShutdownLimitsWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, huntershutdown.Limits{DrainTimeout: 5 * time.Second, Timeout: 10 * time.Second}, got)
	// An unchanged bound default is still omitted, not an explicit request.
	require.Equal(t, cmdutil.SourceDefault, sources[ShutdownDrainTimeoutSetting.Key])
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  shutdown_drain_timeout_ms: 7000\n  shutdown_timeout_ms: 14000\n")))
	got, sources, err = ResolveShutdownLimitsWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, 7*time.Second, got.DrainTimeout)
	require.Equal(t, cmdutil.SourceViper, sources[ShutdownTimeoutSetting.Key])
	t.Setenv(ShutdownDrainTimeoutSetting.Environment, "8000")
	t.Setenv(ShutdownTimeoutSetting.Environment, "16000")
	got, sources, err = ResolveShutdownLimitsWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, huntershutdown.Limits{DrainTimeout: 8 * time.Second, Timeout: 16 * time.Second}, got)
	require.Equal(t, cmdutil.SourceEnvironment, sources[ShutdownTimeoutSetting.Key])
	require.NoError(t, flags.Set(ShutdownDrainTimeoutSetting.Flag, "009000"))
	require.NoError(t, flags.Set(ShutdownTimeoutSetting.Flag, "18000"))
	t.Setenv(ShutdownDrainTimeoutSetting.Environment, "SECRET-invalid")
	t.Setenv(ShutdownTimeoutSetting.Environment, "SECRET-invalid")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter: SECRET-malformed-parent\n")))
	got, sources, err = ResolveShutdownLimitsWithSource(v, flags)
	require.NoError(t, err, "valid explicit flags replace malformed lower sources")
	require.Equal(t, huntershutdown.Limits{DrainTimeout: 9 * time.Second, Timeout: 18 * time.Second}, got)
	require.Equal(t, cmdutil.SourceFlag, sources[ShutdownDrainTimeoutSetting.Key])
	for _, setting := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	unbound := viper.New()
	_, sources, err = ResolveShutdownLimitsWithSource(unbound, nil)
	require.NoError(t, err)
	require.Equal(t, cmdutil.SourceDefault, sources[ShutdownTimeoutSetting.Key])
}

func TestShutdownResolutionRejectsMalformedExplicitValuesAndAncestors(t *testing.T) {
	for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		for _, raw := range []string{"0", "-1", "1.5", "true", "null", "[SECRET]", "{SECRET: true}", "'1ms'", "'+1'", "' 1'", "'1e3'", "'18446744073709551615'"} {
			t.Run(s.Key+"/"+raw, func(t *testing.T) {
				v, flags := shutdownFixture(t)
				require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  "+strings.TrimPrefix(s.Key, "hunter.")+": "+raw+"\n")))
				_, err := ResolveShutdownLimits(v, flags)
				require.ErrorContains(t, err, s.Key)
				require.NotContains(t, err.Error(), "SECRET")
			})
		}
		for _, raw := range []string{"", "0", "-1", "+1", "1.5", "true", "1ms", "SECRET", "18446744073709551615"} {
			v, flags := shutdownFixture(t)
			t.Setenv(s.Environment, raw)
			_, err := ResolveShutdownLimits(v, flags)
			require.ErrorContains(t, err, s.Key)
			require.NotContains(t, err.Error(), "SECRET")
		}
	}
	for _, raw := range []string{"null", "true", "42", "[SECRET]", "SECRET"} {
		v, flags := shutdownFixture(t)
		path := filepath.Join(t.TempDir(), "selected.yaml")
		require.NoError(t, os.WriteFile(path, []byte("hunter: "+raw+"\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
		_, err := ResolveShutdownLimits(v, flags)
		require.ErrorContains(t, err, ShutdownDrainTimeoutSetting.Key)
		t.Setenv(ShutdownDrainTimeoutSetting.Environment, "1")
		t.Setenv(ShutdownTimeoutSetting.Environment, "2")
		_, err = ResolveShutdownLimits(v, flags)
		require.NoError(t, err, "exact environment overrides malformed lower parent")
	}
}

func TestShutdownResolutionChecksDurationArithmeticAndCountIsolation(t *testing.T) {
	v, flags := shutdownFixture(t)
	maximum := min(uint64(math.MaxInt), uint64(math.MaxInt64/int64(time.Millisecond)))
	for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		t.Setenv(s.Environment, strconv.FormatUint(maximum, 10))
	}
	got, err := ResolveShutdownLimits(v, flags)
	require.NoError(t, err)
	require.Equal(t, time.Duration(maximum)*time.Millisecond, got.Timeout)
	for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		t.Setenv(s.Environment, strconv.FormatUint(maximum+1, 10))
		_, err = ResolveShutdownLimits(v, flags)
		require.ErrorContains(t, err, s.Key)
		t.Setenv(s.Environment, strconv.FormatUint(maximum, 10))
	}
	t.Setenv(ShutdownDrainTimeoutSetting.Environment, "11")
	t.Setenv(ShutdownTimeoutSetting.Environment, "10")
	_, err = ResolveShutdownLimits(v, flags)
	require.ErrorContains(t, err, "must not exceed")
	t.Setenv(ShutdownDrainTimeoutSetting.Environment, "SECRET-invalid")
	_, err = ResolveCounts(v, flags)
	require.NoError(t, err, "startup's existing count family must not start validating shutdown")
	for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
		require.NoError(t, os.Unsetenv(s.Environment))
	}
	t.Setenv("SHUTDOWN_TIMEOUT_MS", "SECRET")
	t.Setenv("LIPPYCAT_SHUTDOWN_TIMEOUT_MS", "SECRET")
	_, err = ResolveShutdownLimits(v, flags)
	require.NoError(t, err, "no undocumented environment aliases")
}

func TestShutdownReportMatchesSharedResolverWithoutMutation(t *testing.T) {
	v, flags := shutdownFixture(t)
	require.NoError(t, flags.Set(ShutdownDrainTimeoutSetting.Flag, "003"))
	require.NoError(t, flags.Set(ShutdownTimeoutSetting.Flag, "7"))
	before := v.AllSettings()
	resources, err := Resolve(v, flags)
	require.NoError(t, err)
	expected, err := ResolveShutdownLimits(v, flags)
	require.NoError(t, err)
	require.Equal(t, expected, resources.Shutdown)
	for _, mode := range []string{"live", "offline"} {
		report, err := resources.Report(mode)
		require.NoError(t, err)
		for _, s := range []cmdutil.CountSetting{ShutdownDrainTimeoutSetting, ShutdownTimeoutSetting} {
			row := reportResource(t, report, s.Key)
			require.Equal(t, "active", row.Status)
			require.Equal(t, "milliseconds", row.Unit)
			require.Equal(t, cmdutil.SourceFlag, row.Source)
			require.Nil(t, row.Backend)
		}
		require.EqualValues(t, 3, reportResource(t, report, ShutdownDrainTimeoutSetting.Key).Effective)
		require.EqualValues(t, 7, reportResource(t, report, ShutdownTimeoutSetting.Key).Requested)
	}
	require.Equal(t, before, v.AllSettings())
}
