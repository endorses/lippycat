//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSecurityValidationPrecedesDebugListener(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	for _, tc := range []struct{ yaml, production, want string }{
		{"insecure: SECRET-invalid", "", "hunter.insecure must be true or false"},
		{"insecure: null", "", "hunter.insecure must be true or false"},
		{"tls:\n    skip_verify: 1", "", "hunter.tls.skip_verify must be true or false"},
		{"insecure: true", "TRUE", "does not allow --insecure"},
		{"insecure: false", "SECRET-production", "LIPPYCAT_PRODUCTION"},
	} {
		viper.Reset()
		t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
		eventPolicyFlags = pflag.NewFlagSet("security", pflag.ContinueOnError)
		var insecure, other bool
		cmdutil.RegisterSecurityBoolFlag(eventPolicyFlags, &insecure, "insecure", "hunter.insecure", "test")
		cmdutil.RegisterSecurityBoolFlag(eventPolicyFlags, &other, "tls-skip-verify", "hunter.tls.skip_verify", "test")
		path := filepath.Join(t.TempDir(), "security.yaml")
		require.NoError(t, os.WriteFile(path, []byte("hunter:\n  "+tc.yaml+"\n  debug_listen: 0.0.0.0:0\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug", "security must fail before debug listener validation")
	}
}

func TestCheckedHunterConfigConsumesSecurityBooleanSources(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := eventPolicyFlags
	viper.Reset()
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	viper.AutomaticEnv()
	t.Setenv("HUNTER.INSECURE", "true")
	t.Setenv("HUNTER.TLS.SKIP_VERIFY", "PRIVATE-unbound")
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	eventPolicyFlags = pflag.NewFlagSet("security", pflag.ContinueOnError)
	var insecure, skip bool
	cmdutil.RegisterSecurityBoolFlag(eventPolicyFlags, &insecure, "insecure", "hunter.insecure", "test")
	cmdutil.RegisterSecurityBoolFlag(eventPolicyFlags, &skip, "tls-skip-verify", "hunter.tls.skip_verify", "test")
	baseline, err := buildHunterConfigChecked(hunterConfigSpec{protocol: protocolcatalog.MustLookup("generic")})
	require.NoError(t, err)
	require.True(t, baseline.TLSEnabled)
	require.False(t, baseline.TLSSkipVerify)
	path := filepath.Join(t.TempDir(), "hunter.yaml")
	require.NoError(t, os.WriteFile(path, []byte("hunter:\n  insecure: true\n  tls:\n    skip_verify: false\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
	spec := hunterConfigSpec{protocol: protocolcatalog.MustLookup("generic")}
	config, err := buildHunterConfigChecked(spec)
	require.NoError(t, err)
	checkReport := func(wantSource cmdutil.SettingSource) {
		t.Helper()
		settings, err := hunterconfig.Resolve(viper.GetViper(), eventPolicyFlags)
		require.NoError(t, err)
		report, err := settings.Report("live")
		require.NoError(t, err)
		decisions := map[string]hunterconfig.Resource{}
		for _, row := range report.Resources {
			decisions[row.Key] = row
		}
		require.Equal(t, !config.TLSEnabled, decisions["hunter.insecure"].Requested)
		require.Equal(t, config.TLSSkipVerify, decisions["hunter.tls.skip_verify"].Requested)
		require.Equal(t, wantSource, decisions["hunter.tls.skip_verify"].Source)
	}
	checkReport(cmdutil.SourceConfiguration)
	require.False(t, config.TLSEnabled)
	t.Setenv("LIPPYCAT_HUNTER_INSECURE", "false")
	t.Setenv("LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", "true")
	config, err = buildHunterConfigChecked(spec)
	require.NoError(t, err)
	require.True(t, config.TLSEnabled)
	require.True(t, config.TLSSkipVerify)
	checkReport(cmdutil.SourceEnvironment)
	require.NoError(t, eventPolicyFlags.Set("tls-skip-verify", "false"))
	config, err = buildHunterConfigChecked(spec)
	require.NoError(t, err)
	require.False(t, config.TLSSkipVerify)
	checkReport(cmdutil.SourceFlag)
}
