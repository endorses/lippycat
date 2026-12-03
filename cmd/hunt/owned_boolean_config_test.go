//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func ownedBooleanFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v, flags := hunterBooleanFixture(t)
	for _, env := range []string{includeHTTPHeadersSetting.Environment, hunterDNSTunnelingSetting.Environment} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	return v, flags
}

func TestHunterOwnedBooleansIgnoreDottedEnvironmentAliases(t *testing.T) {
	for _, setting := range []cmdutil.BoolSetting{debugAccessSetting, dnsNoticesSetting, inventorySetting, sshSetting, includeHTTPHeadersSetting} {
		t.Run(setting.Key, func(t *testing.T) {
			v, flags := ownedBooleanFixture(t)
			v.AutomaticEnv()
			alias := "true"
			if setting.Default {
				alias = "false"
			}
			t.Setenv(strings.ToUpper(setting.Key), alias)
			values, err := resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.Equal(t, setting.Default, values.value(setting))

			t.Setenv(setting.Environment, alias)
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.Equal(t, !setting.Default, values.value(setting))
		})
	}
}

func TestHunterDNSNoticesPresenceUsesCanonicalEnvironment(t *testing.T) {
	v, flags := ownedBooleanFixture(t)
	v.AutomaticEnv()
	t.Setenv("DNS.DETECT_TUNNELING", "true")
	values, err := resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.dnsNoticesProvided)
	require.False(t, values.value(dnsNoticesSetting))

	t.Setenv("EVENTS.DNS.NOTICES", "false")
	t.Setenv(hunterDNSTunnelingSetting.Environment, "true")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.True(t, values.value(dnsNoticesSetting), "the dotted alias must not mask the selected legacy setting")

	t.Setenv(dnsNoticesSetting.Environment, "false")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.True(t, values.dnsNoticesProvided)
	require.False(t, values.value(dnsNoticesSetting))
}

func TestHunterHeaderBooleanStrictSourcesAndOwnedProjection(t *testing.T) {
	v, flags := ownedBooleanFixture(t)
	values, err := resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.value(includeHTTPHeadersSetting))
	require.Empty(t, includeHTTPHeadersSetting.Flag, "this setting must not invent a CLI flag")
	loadEventSpoolAgeYAML(t, v, "logs:\n  include_http_headers: true\n")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.True(t, values.value(includeHTTPHeadersSetting))
	t.Setenv(includeHTTPHeadersSetting.Environment, "FaLsE")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.value(includeHTTPHeadersSetting))
	t.Setenv(includeHTTPHeadersSetting.Environment, "TRUE")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	// Projection has no dependency on the process-global Viper or a later edit
	// to the selected configuration owner.
	v.Set(includeHTTPHeadersSetting.Key, false)
	t.Setenv(includeHTTPHeadersSetting.Environment, "SECRET-invalid")
	policy := eventconfig.Default()
	config := hunter.Config{EventAnalysis: &policy}
	values.apply(&config)
	require.True(t, config.IncludeHTTPHeaders)
}

func TestHunterHeaderBooleanRejectsMalformedSources(t *testing.T) {
	for _, raw := range []string{"null", "0", "1", "0.0", `"t"`, `"false "`, `""`, "[]", "{}", `"SECRET-invalid"`} {
		v, flags := ownedBooleanFixture(t)
		loadEventSpoolAgeYAML(t, v, hunterSettingYAML(includeHTTPHeadersSetting.Key, raw))
		_, err := resolveHunterBooleans(v, flags)
		require.ErrorContains(t, err, includeHTTPHeadersSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		t.Setenv(includeHTTPHeadersSetting.Environment, "false")
		values, err := resolveHunterBooleans(v, flags)
		require.NoError(t, err, "the documented environment supersedes malformed file values")
		require.False(t, values.value(includeHTTPHeadersSetting))
	}
	for _, raw := range []string{"", "0", "1", "t", "yes", " true", "false\n", "SECRET-invalid"} {
		v, flags := ownedBooleanFixture(t)
		t.Setenv(includeHTTPHeadersSetting.Environment, raw)
		_, err := resolveHunterBooleans(v, flags)
		require.ErrorContains(t, err, includeHTTPHeadersSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	v, flags := ownedBooleanFixture(t)
	v.Set("logs", map[string]any{"include_http_headers": nil})
	_, err := resolveHunterBooleans(v, flags)
	require.ErrorContains(t, err, includeHTTPHeadersSetting.Key)
}

func TestHunterLegacyDNSBooleanStrictPresenceAndPrecedence(t *testing.T) {
	for _, raw := range []string{"null", "0", "1", "0.0", `"t"`, `"false "`, `""`, "[]", "{}", `"SECRET-invalid"`} {
		v, flags := ownedBooleanFixture(t)
		loadEventSpoolAgeYAML(t, v, hunterSettingYAML(hunterDNSTunnelingSetting.Key, raw))
		_, err := resolveHunterBooleans(v, flags)
		require.ErrorContains(t, err, hunterDNSTunnelingSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		require.NoError(t, flags.Set(dnsNoticesSetting.Flag, "false"))
		values, err := resolveHunterBooleans(v, flags)
		require.NoError(t, err, "explicit canonical false does not parse an ignored legacy value")
		require.False(t, values.value(dnsNoticesSetting))
	}
	for _, legacy := range []bool{false, true} {
		v, flags := ownedBooleanFixture(t)
		v.Set(hunterDNSTunnelingSetting.Key, legacy)
		v.Set("processor.tunneling_command", "existing-command")
		values, err := resolveHunterBooleans(v, flags)
		require.NoError(t, err)
		require.Equal(t, legacy, values.value(dnsNoticesSetting), "explicit legacy false wins over command fallback")
		v.Set(hunterDNSTunnelingSetting.Key, !legacy)
		policy := eventconfig.Default()
		config := hunter.Config{EventAnalysis: &policy}
		values.apply(&config)
		require.Equal(t, legacy, config.EventAnalysis.EffectiveDNS().DetectTunneling)
	}
	v, flags := ownedBooleanFixture(t)
	v.Set("processor.tunneling_command", "existing-command")
	values, err := resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.True(t, values.value(dnsNoticesSetting))
	v, flags = ownedBooleanFixture(t)
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.value(dnsNoticesSetting), "other profiles keep notices off when all inputs are absent")
	v.Set("dns", map[string]any{"detect_tunneling": nil})
	_, err = resolveHunterBooleans(v, flags)
	require.ErrorContains(t, err, hunterDNSTunnelingSetting.Key)
	t.Setenv(hunterDNSTunnelingSetting.Environment, "false")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.value(dnsNoticesSetting))
}

func TestHunterDNSHookFallbackValidatesOnlySelectedString(t *testing.T) {
	const key = "processor.tunneling_command"
	for _, raw := range []string{"null", "false", "0", "1.5", "[PRIVATE-command]", "{PRIVATE: command}"} {
		t.Run(raw, func(t *testing.T) {
			v, flags := ownedBooleanFixture(t)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(key, raw))
			_, err := resolveHunterBooleans(v, flags)
			require.ErrorContains(t, err, key)
			require.NotContains(t, err.Error(), "PRIVATE")
			t.Setenv(hunterDNSTunnelingSetting.Environment, "false")
			values, err := resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.True(t, values.dnsNoticesProvided)
			require.False(t, values.value(dnsNoticesSetting))
			t.Setenv(hunterDNSTunnelingSetting.Environment, "PRIVATE-invalid")
			t.Setenv(dnsNoticesSetting.Environment, "false")
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.True(t, values.dnsNoticesProvided)
			require.False(t, values.value(dnsNoticesSetting))
		})
	}
	for _, tc := range []struct {
		raw     string
		enabled bool
	}{
		{"''", false},
		{"'false'", true},
		{"'echo PRIVATE-command'", true},
	} {
		v, flags := ownedBooleanFixture(t)
		loadEventSpoolAgeYAML(t, v, hunterSettingYAML(key, tc.raw))
		values, err := resolveHunterBooleans(v, flags)
		require.NoError(t, err)
		require.Equal(t, tc.enabled, values.dnsNoticesProvided)
		require.Equal(t, tc.enabled, values.value(dnsNoticesSetting))
	}
}

func TestDedicatedDNSCanonicalFalseSkipsMalformedLegacy(t *testing.T) {
	for _, source := range []string{"flag", "environment", "file"} {
		t.Run(source, func(t *testing.T) {
			v, flags := hunterDNSConfigFixture(t)
			t.Setenv(dnsNoticesSetting.Environment, "")
			require.NoError(t, os.Unsetenv(dnsNoticesSetting.Environment))
			var notices bool
			cmdutil.RegisterBoolFlag(flags, &notices, dnsNoticesSetting, "", "")
			require.NoError(t, v.BindPFlag(dnsNoticesSetting.Key, flags.Lookup(dnsNoticesSetting.Flag)))
			readHunterDNSYAML(t, v, "dns:\n  detect_tunneling: SECRET-invalid\n")
			switch source {
			case "flag":
				require.NoError(t, flags.Set(dnsNoticesSetting.Flag, "false"))
			case "environment":
				t.Setenv(dnsNoticesSetting.Environment, "false")
				// The dedicated resolver receives a local Viper without the
				// command init's environment bindings.
				require.NoError(t, v.BindEnv(dnsNoticesSetting.Key, dnsNoticesSetting.Environment))
			case "file":
				readHunterDNSYAML(t, v, "events:\n  dns:\n    notices: false\ndns:\n  detect_tunneling: SECRET-invalid\n")
			}
			got, err := resolveHunterDNSConfig(v, flags)
			require.NoError(t, err)
			require.False(t, got.DetectTunneling)
		})
	}
	v, flags := hunterDNSConfigFixture(t)
	got, err := resolveHunterDNSConfig(v, flags)
	require.NoError(t, err)
	require.True(t, got.DetectTunneling, "the dedicated omitted legacy default stays true")
}
