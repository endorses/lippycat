package cmdutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func securityBoolFixture(t *testing.T, contents string) (*viper.Viper, *pflag.FlagSet, SecurityBoolSetting) {
	t.Helper()
	setting := SecurityBoolSetting{Key: "hunter.insecure", Flag: "insecure", Environment: "LIPPYCAT_TEST_SECURITY_BOOL", LegacyFileKey: "insecure"}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target bool
	RegisterSecurityBoolFlag(flags, &target, setting.Flag, setting.Key, "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
	require.NoError(t, LoadConfigFile(v, path))
	return v, flags, setting
}

func TestSecurityBoolFilePrecedenceAndSnapshot(t *testing.T) {
	v, flags, setting := securityBoolFixture(t, "hunter:\n  insecure: true\n")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.True(t, value)
	t.Setenv(setting.Environment, "false")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value)
	require.NoError(t, flags.Set(setting.Flag, "false"))
	t.Setenv(setting.Environment, "SECRET-invalid")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value, "explicit CLI false wins over invalid environment and true YAML")
	flags.Lookup(setting.Flag).Changed = false
	require.NoError(t, os.Unsetenv(setting.Environment))
	// Same-file comparisons and fallback use the selected bytes, not merged
	// Viper values or bytes subsequently replacing the selected path.
	v.Set(setting.Key, false)
	require.NoError(t, os.WriteFile(v.ConfigFileUsed(), []byte("hunter:\n  insecure: false\n"), 0600))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.True(t, value)
	require.NoError(t, LoadConfigFile(v, v.ConfigFileUsed()))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value)
}

func TestSecurityBoolLegacyFileOnlyAndConflict(t *testing.T) {
	for _, contents := range []string{"insecure: true\n", "insecure: true\nhunter:\n  insecure: true\n"} {
		v, flags, setting := securityBoolFixture(t, contents)
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.True(t, value)
	}
	v, flags, setting := securityBoolFixture(t, "insecure: true\nhunter:\n  insecure: false\n")
	t.Setenv(setting.Environment, "true")
	require.NoError(t, flags.Set(setting.Flag, "false"))
	_, err := setting.Resolve(v, flags)
	require.ErrorContains(t, err, "hunter.insecure conflicts with insecure")
	v, flags, setting = securityBoolFixture(t, "other: true\n")
	v.Set("insecure", true)
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, value, "legacy root insecure is file-only")
}

func TestSecurityBoolRejectsMalformedValuesAndNullAncestors(t *testing.T) {
	for _, raw := range []string{"null", "1", "0", "1.0", "[]", "{}", "[true]", "SECRET-invalid", "' true '", "''", "on", "t"} {
		t.Run(raw, func(t *testing.T) {
			v, flags, setting := securityBoolFixture(t, "hunter:\n  insecure: "+raw+"\n")
			_, err := setting.Resolve(v, flags)
			require.EqualError(t, err, "hunter.insecure must be true or false")
			require.NotContains(t, err.Error(), "SECRET")
			t.Setenv(setting.Environment, "false")
			value, err := setting.Resolve(v, flags)
			require.NoError(t, err)
			require.False(t, value)
		})
	}
	for _, contents := range []string{"hunter: null\n", "hunter: []\n", "hunter: SECRET\n", "hunter:\n  tls: null\n", "hunter:\n  tls: []\n"} {
		v, flags, setting := securityBoolFixture(t, contents)
		setting.Key, setting.Flag, setting.LegacyFileKey = "hunter.tls.skip_verify", "tls-skip-verify", ""
		_, err := setting.Resolve(v, flags)
		require.EqualError(t, err, "hunter.tls.skip_verify must be true or false")
	}
}

func TestSecurityBoolFullWordsOnlyAcrossSources(t *testing.T) {
	for _, text := range []string{"true", "TRUE", "True", "false", "FALSE", "False"} {
		v, flags, setting := securityBoolFixture(t, "hunter:\n  insecure: '"+text+"'\n")
		want := strings.EqualFold(text, "true")
		value, err := setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, want, value)
		t.Setenv(setting.Environment, text)
		value, err = setting.Resolve(v, flags)
		require.NoError(t, err)
		require.Equal(t, want, value)
	}
	for _, text := range []string{"", "1", "0", "on", "t", " true ", "SECRET-invalid"} {
		v, flags, setting := securityBoolFixture(t, "{}\n")
		t.Setenv(setting.Environment, text)
		_, err := setting.Resolve(v, flags)
		require.EqualError(t, err, "hunter.insecure must be true or false")
	}
}

func TestSecurityBoolCLIContractAndSafeErrors(t *testing.T) {
	for _, text := range []string{"1", "0", "on", "t", "SECRET-invalid"} {
		command := &cobra.Command{Use: "test", Run: func(*cobra.Command, []string) { t.Fatal("invalid flag reached handler") }}
		var target bool
		RegisterSecurityBoolFlag(command.Flags(), &target, "insecure", "hunter.insecure", "test")
		InstallSecurityFlagErrors(command)
		command.SetOut(&bytes.Buffer{})
		command.SetErr(&bytes.Buffer{})
		command.SetArgs([]string{"--insecure=" + text})
		err := command.Execute()
		require.EqualError(t, err, "hunter.insecure must be true or false")
		require.False(t, target)
	}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target bool
	RegisterSecurityBoolFlag(flags, &target, "insecure", "hunter.insecure", "test")
	require.Equal(t, "bool", flags.Lookup("insecure").Value.Type())
	require.Equal(t, "true", flags.Lookup("insecure").NoOptDefVal)
	require.NoError(t, flags.Parse([]string{"--insecure"}))
	require.True(t, target)
	require.NoError(t, flags.Set("insecure", "false"))
	require.False(t, target)
}

func TestSecurityBoolDirectReadConfigDoesNotMixFlagWithFileAliases(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("insecure: false\nhunter:\n  insecure: false\n")))
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target bool
	RegisterSecurityBoolFlag(flags, &target, "insecure", "hunter.insecure", "test")
	require.NoError(t, v.BindPFlag("hunter.insecure", flags.Lookup("insecure")))
	require.NoError(t, flags.Set("insecure", "true"))
	setting := SecurityBoolSetting{Key: "hunter.insecure", Flag: "insecure", LegacyFileKey: "insecure"}
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.True(t, value)
}

func TestSecurityTransportProductionAndRolePolicy(t *testing.T) {
	for _, role := range []string{"hunter", "tap", "processor", "watch"} {
		server := role == "tap" || role == "processor"
		for _, production := range []string{"true", "TRUE", "True", "SECRET-invalid"} {
			t.Setenv("LIPPYCAT_PRODUCTION", production)
			v := viper.New()
			v.Set(role+".insecure", true)
			_, err := ResolveSecurityTransport(v, nil, role, server)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
		}
		t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
		v := viper.New()
		v.Set(role+".tls.client_auth", true)
		result, err := ResolveSecurityTransport(v, nil, role, server)
		require.NoError(t, err)
		require.True(t, result.Production)
		if !server {
			v.Set(role+".tls.skip_verify", true)
			_, err = ResolveSecurityTransport(v, nil, role, server)
			require.ErrorContains(t, err, "tls-skip-verify")
		}
	}
}
