//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterBooleanFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("hunter-booleans", pflag.ContinueOnError)
	for _, setting := range hunterBooleanSettings() {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		var value bool
		cmdutil.RegisterBoolFlag(flags, &value, setting, "", "")
	}
	t.Setenv(hunterDiskDirectoryEnvironment, "")
	require.NoError(t, os.Unsetenv(hunterDiskDirectoryEnvironment))
	flags.String("disk-buffer-dir", defaultHunterDiskDirectory, "")
	require.NoError(t, v.BindPFlag(hunterDiskDirectoryKey, flags.Lookup("disk-buffer-dir")))
	require.NoError(t, bindHunterBooleanSettings(v, flags))
	return v, flags
}

func hunterSettingYAML(key, value string) string {
	parts := strings.Split(key, ".")
	var text strings.Builder
	for i, part := range parts {
		text.WriteString(strings.Repeat("  ", i) + part + ":")
		if i == len(parts)-1 {
			text.WriteString(" " + value)
		}
		text.WriteByte('\n')
	}
	return text.String()
}

func TestCommonHunterBooleansSourcesAndExplicitFalse(t *testing.T) {
	for _, setting := range hunterBooleanSettings() {
		t.Run(setting.Key, func(t *testing.T) {
			v, flags := hunterBooleanFixture(t)
			values, err := resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.Equal(t, setting.Default, values.value(setting))
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(setting.Key, "true"))
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.True(t, values.value(setting))
			t.Setenv(setting.Environment, "FaLsE")
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.False(t, values.value(setting))
			t.Setenv(setting.Environment, "TrUe")
			require.NoError(t, flags.Set(setting.Flag, "FaLsE"))
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.False(t, values.value(setting))
			t.Setenv(setting.Environment, "SECRET-invalid")
			values, err = resolveHunterBooleans(v, flags)
			require.NoError(t, err, "explicit false supersedes malformed environment")
			require.False(t, values.value(setting))
		})
	}
}

func TestCommonHunterBooleansMalformedSelectedSources(t *testing.T) {
	for _, setting := range hunterBooleanSettings() {
		t.Run(setting.Key, func(t *testing.T) {
			for _, raw := range []string{"null", "0", "1", "0.0", `"t"`, `"false "`, `""`, "[]", "{}", `"SECRET-invalid"`} {
				v, flags := hunterBooleanFixture(t)
				loadEventSpoolAgeYAML(t, v, hunterSettingYAML(setting.Key, raw))
				_, err := resolveHunterBooleans(v, flags)
				require.ErrorContains(t, err, setting.Key)
				require.NotContains(t, err.Error(), "SECRET")
				t.Setenv(setting.Environment, "false")
				values, err := resolveHunterBooleans(v, flags)
				require.NoError(t, err)
				require.False(t, values.value(setting))
			}
			v, flags := hunterBooleanFixture(t)
			for _, raw := range []string{"", "0", "1", "t", "f", "yes", "no", " true", "false\n", "SECRET-invalid"} {
				t.Setenv(setting.Environment, raw)
				_, err := resolveHunterBooleans(v, flags)
				require.ErrorContains(t, err, setting.Key)
				require.NotContains(t, err.Error(), "SECRET")
			}
		})
	}
}

func TestCommonHunterEventBooleanFileAliases(t *testing.T) {
	for _, setting := range []cmdutil.BoolSetting{eventFallbackSetting, dnsNoticesSetting, inventorySetting, sshSetting} {
		for _, root := range []bool{true, false} {
			v, flags := hunterBooleanFixture(t)
			key := strings.TrimPrefix(setting.Key, "hunter.")
			if !root {
				key = "hunter." + key
			}
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(key, `"FaLsE"`))
			values, err := resolveHunterBooleans(v, flags)
			require.NoError(t, err)
			require.False(t, values.value(setting))
		}
	}
}

func TestCheckedCommonHunterBooleanProjectionAndProtocolDiskWiring(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	v, flags := hunterBooleanFixture(t)
	*viper.GetViper(), eventPolicyFlags = *v, flags
	viper.Set("hunter.processor_addr", "processor.example:55555")
	viper.Set("hunter.forward_mode", "events") // Event fallback requires event mode.
	for _, setting := range hunterBooleanSettings() {
		t.Setenv(setting.Environment, "TrUe")
	}
	t.Setenv(hunterDiskDirectoryEnvironment, t.TempDir())
	for _, name := range []string{"generic", "radius", "dns", "http", "tls", "email", "voip"} {
		t.Run(name, func(t *testing.T) {
			if name == "voip" {
				t.Setenv(hunterVoIPUDPOnlySetting.Environment, "true")
				_, err := buildHunterConfigChecked(protocolHunterConfigSpec(name, ""))
				require.ErrorContains(t, err, "without packet fallback")
				t.Setenv(eventFallbackSetting.Environment, "false")
			}
			config, err := buildHunterConfigChecked(protocolHunterConfigSpec(name, ""))
			require.NoError(t, err, name)
			require.NotNil(t, config.Promiscuous)
			require.True(t, *config.Promiscuous, name)
			require.True(t, config.ESPConfig.Enabled)
			require.True(t, config.ESPConfig.Explicit)
			require.True(t, config.DiskBufferEnabled, name)
			require.Equal(t, os.Getenv(hunterDiskDirectoryEnvironment), config.DiskBufferDir)
			require.Equal(t, name != "voip", config.EventFallbackToPackets)
			require.True(t, config.EventAnalysis.Inventory.Enabled)
			require.True(t, config.EventAnalysis.EffectiveDNS().DetectTunneling)
			require.True(t, config.EventAnalysis.EffectiveSSH().Enabled)
		})
	}
	for _, setting := range hunterBooleanSettings() {
		require.Equal(t, "TrUe", viper.Get(setting.Key), "resolution must not replace source input")
		require.NoError(t, flags.Set(setting.Flag, "false"))
	}
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, err)
	require.False(t, *config.Promiscuous)
	require.False(t, config.ESPConfig.Enabled)
	require.False(t, config.DiskBufferEnabled)
	require.False(t, config.EventFallbackToPackets)
	require.False(t, config.EventAnalysis.Inventory.Enabled)
	require.False(t, config.EventAnalysis.EffectiveDNS().DetectTunneling)
	require.False(t, config.EventAnalysis.EffectiveSSH().Enabled)
}

func TestCommonHunterBooleanValidationPrecedesDebugAndRuntime(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	for _, setting := range hunterBooleanSettings() {
		v, flags := hunterBooleanFixture(t)
		*viper.GetViper(), eventPolicyFlags = *v, flags
		viper.Set("hunter.debug_listen", "invalid-debug-address")
		t.Setenv(setting.Environment, "SECRET-invalid")
		err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
		require.ErrorContains(t, err, setting.Key)
		require.NotContains(t, err.Error(), "SECRET")
		_, err = buildHunterConfigChecked(protocolHunterConfigSpec("generic", ""))
		require.ErrorContains(t, err, setting.Key)
	}
}

func TestHunterDiskDirectoryAtStartupIgnoresDottedEnvironment(t *testing.T) {
	installCommonConfigFixture(t)
	v := viper.GetViper()
	v.AutomaticEnv()
	t.Setenv(hunterDiskDirectoryEnvironment, "")
	require.NoError(t, os.Unsetenv(hunterDiskDirectoryEnvironment))
	t.Setenv("HUNTER.DISK_BUFFER.DIR", "/unintended/overflow")
	t.Setenv("LIPPYCAT_HUNTER.DISK_BUFFER.DIR", "/unintended/prefixed-overflow")
	t.Setenv("LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED", "true")
	check := func(want string) {
		t.Helper()
		config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
		require.NoError(t, err)
		require.True(t, config.DiskBufferEnabled)
		require.Equal(t, want, config.DiskBufferDir)
	}
	check(defaultHunterDiskDirectory)
	loadEventSpoolAgeYAML(t, v, hunterSettingYAML(hunterDiskDirectoryKey, "/selected/file"))
	check("/selected/file")
	v.Set(hunterDiskDirectoryKey, "/programmatic/path")
	check("/programmatic/path")
	t.Setenv(hunterDiskDirectoryEnvironment, " /canonical path ")
	check(" /canonical path ")
}

func TestHunterDiskDirectoryProgrammaticNull(t *testing.T) {
	v, flags := hunterBooleanFixture(t)
	v.Set("hunter.disk_buffer", map[string]any{"dir": nil})
	_, err := resolveHunterDiskDirectory(v, flags)
	require.ErrorContains(t, err, hunterDiskDirectoryKey)
	t.Setenv(hunterDiskDirectoryEnvironment, "/valid")
	directory, err := resolveHunterDiskDirectory(v, flags)
	require.NoError(t, err)
	require.Equal(t, "/valid", directory)
}

func TestHunterDiskDirectorySelectedSources(t *testing.T) {
	v, flags := hunterBooleanFixture(t)
	loadEventSpoolAgeYAML(t, v, "hunter:\n  disk_buffer:\n    dir: /selected/file\n")
	directory, err := resolveHunterDiskDirectory(v, flags)
	require.NoError(t, err)
	require.Equal(t, "/selected/file", directory, "unchanged flag default must not mask the selected file")
	t.Setenv(hunterDiskDirectoryEnvironment, "/environment/path")
	directory, err = resolveHunterDiskDirectory(v, flags)
	require.NoError(t, err)
	require.Equal(t, "/environment/path", directory)
	require.NoError(t, flags.Set("disk-buffer-dir", "/explicit/path"))
	t.Setenv(hunterDiskDirectoryEnvironment, "")
	directory, err = resolveHunterDiskDirectory(v, flags)
	require.NoError(t, err)
	require.Equal(t, "/explicit/path", directory)
	for _, raw := range []string{"null", "true", "17", "[]", "{}", `""`, `"bad\0path"`} {
		v, flags := hunterBooleanFixture(t)
		loadEventSpoolAgeYAML(t, v, hunterSettingYAML(hunterDiskDirectoryKey, raw))
		_, err := resolveHunterDiskDirectory(v, flags)
		require.ErrorContains(t, err, hunterDiskDirectoryKey)
		t.Setenv(hunterDiskDirectoryEnvironment, "/valid")
		directory, err := resolveHunterDiskDirectory(v, flags)
		require.NoError(t, err)
		require.Equal(t, "/valid", directory)
	}
}

func TestCommonHunterDNSNoticesPreserveLegacyFallback(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	v, flags := hunterBooleanFixture(t)
	*viper.GetViper(), eventPolicyFlags = *v, flags
	viper.Set("hunter.processor_addr", "processor.example:55555")
	viper.Set("dns.detect_tunneling", true)
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("dns", ""))
	require.NoError(t, err)
	require.True(t, config.EventAnalysis.EffectiveDNS().DetectTunneling, "an unchanged canonical flag default must not mask legacy DNS settings")
	require.NoError(t, flags.Set("dns-notices", "false"))
	config, err = buildHunterConfigChecked(protocolHunterConfigSpec("dns", ""))
	require.NoError(t, err)
	require.False(t, config.EventAnalysis.EffectiveDNS().DetectTunneling, "explicit canonical false overrides legacy true")
}
