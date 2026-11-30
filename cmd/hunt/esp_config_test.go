//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func resolvedTestESPICV(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	esp, err := hunterconfig.ResolveESP(v, flags)
	return esp.Config.ICVSize, err
}

func hunterESPICVFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	for _, name := range []string{hunterESPICVSetting.Environment, "ESP_ICV_SIZE"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	v := viper.New()
	flags := pflag.NewFlagSet("esp", pflag.ContinueOnError)
	var size int
	cmdutil.RegisterCountFlag(flags, &size, hunterESPICVSetting, "", "")
	require.NoError(t, v.BindPFlag(hunterESPICVSetting.Key, flags.Lookup(hunterESPICVSetting.Flag)))
	return v, flags
}

func TestHunterESPICVSourcePrecedenceAndZero(t *testing.T) {
	v, flags := hunterESPICVFixture(t)
	got, err := resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Equal(t, -1, got)
	loadEventSpoolAgeYAML(t, v, "esp_icv_size: 12\n")
	got, err = resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Equal(t, 12, got)
	t.Setenv(hunterESPICVSetting.Environment, "8")
	got, err = resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Equal(t, 8, got)
	require.NoError(t, flags.Set(hunterESPICVSetting.Flag, "0"))
	got, err = resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Zero(t, got)
	t.Setenv(hunterESPICVSetting.Environment, "PRIVATE-invalid")
	got, err = resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Zero(t, got, "explicit CLI zero overrides malformed environment")
}

func TestHunterESPICVSelectedFileForms(t *testing.T) {
	for _, value := range []int{-1, 0, 8, 12, 16} {
		for _, quoted := range []bool{false, true} {
			t.Run(strconv.Itoa(value)+strconv.FormatBool(quoted), func(t *testing.T) {
				v, flags := hunterESPICVFixture(t)
				raw := strconv.Itoa(value)
				if quoted {
					raw = strconv.Quote(raw)
				}
				loadEventSpoolAgeYAML(t, v, "esp_icv_size: "+raw+"\n")
				got, err := resolvedTestESPICV(v, flags)
				require.NoError(t, err)
				require.Equal(t, value, got)
			})
		}
	}
	for _, raw := range []string{"null", "true", "false", "[]", "{}", "0.0", "12.5", "-2", "7", "17", "18446744073709551616", `"PRIVATE-invalid"`, `""`, `" 12"`, `"12 "`, `"0x8"`} {
		t.Run(raw, func(t *testing.T) {
			v, flags := hunterESPICVFixture(t)
			loadEventSpoolAgeYAML(t, v, "esp_icv_size: "+raw+"\n")
			_, err := resolvedTestESPICV(v, flags)
			require.ErrorContains(t, err, "esp_icv_size")
			require.NotContains(t, err.Error(), "PRIVATE")
			t.Setenv(hunterESPICVSetting.Environment, "0")
			got, err := resolvedTestESPICV(v, flags)
			require.NoError(t, err)
			require.Zero(t, got, "valid higher source overrides malformed file")
		})
	}
}

func TestHunterESPICVCanonicalEnvironmentOnly(t *testing.T) {
	v, flags := hunterESPICVFixture(t)
	v.AutomaticEnv()
	t.Setenv("ESP_ICV_SIZE", "7")
	got, err := resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Equal(t, -1, got)
	loadEventSpoolAgeYAML(t, v, "esp_icv_size: 12\n")
	got, err = resolvedTestESPICV(v, flags)
	require.NoError(t, err)
	require.Equal(t, 12, got)
	require.Equal(t, "", v.GetEnvPrefix(), "resolution must not change the owner's lookup rules")
	for _, raw := range []string{"", "7", "-2", "0.0", "12.5", "true", "null", " 12", "12 ", "0x8", "18446744073709551616", "PRIVATE-invalid"} {
		t.Setenv(hunterESPICVSetting.Environment, raw)
		_, err = resolvedTestESPICV(v, flags)
		require.ErrorContains(t, err, "esp_icv_size")
		require.NotContains(t, err.Error(), "PRIVATE")
	}
}

func TestHunterESPSwitchesCanonicalEnvironmentOnly(t *testing.T) {
	v, flags := hunterBooleanFixture(t)
	v.AutomaticEnv()
	t.Setenv("ESP_NULL", "true")
	t.Setenv("ESP_HEURISTIC", "true")
	values, err := resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.False(t, values.espConfig.Enabled)
	t.Setenv(espHeuristicSetting.Environment, "true")
	values, err = resolveHunterBooleans(v, flags)
	require.NoError(t, err)
	require.True(t, values.espConfig.Enabled)
	require.False(t, values.espConfig.Explicit)
}

func TestHunterESPICVFlagLexicalErrorsDoNotMutate(t *testing.T) {
	_, flags := hunterESPICVFixture(t)
	flag := flags.Lookup(hunterESPICVSetting.Flag)
	require.Equal(t, "int", flag.Value.Type())
	require.Equal(t, "-1", flag.DefValue)
	require.NoError(t, flags.Set(hunterESPICVSetting.Flag, "12"))
	for _, raw := range []string{"", "0x8", "0o10", "12.0", "true", " 8", "8 ", "18446744073709551616"} {
		require.Error(t, flags.Set(hunterESPICVSetting.Flag, raw))
		require.Equal(t, "12", flag.Value.String())
	}
}

func TestHunterESPICVCheckedProjectionAllProtocolsAndBeforeDebug(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	v, flags := hunterESPICVFixture(t)
	*viper.GetViper(), eventPolicyFlags = *v, flags
	loadEventSpoolAgeYAML(t, viper.GetViper(), "esp_icv_size: 12\nesp_null: true\n")
	// Once selected, projection must not consult an unrelated global reader.
	values, err := resolveHunterBooleans(viper.GetViper(), flags)
	require.NoError(t, err)
	viper.Set("esp_icv_size", 7)
	for _, name := range []string{"generic", "dns", "tls", "http", "email", "radius", "voip"} {
		// Use the selected candidate directly to test no later global normalization.
		config := buildHunterConfig(protocolHunterConfigSpec(name, ""))
		values.apply(&config)
		require.NotNil(t, config.ESPConfig)
		require.Equal(t, 12, config.ESPConfig.ICVSize)
		require.True(t, config.ESPConfig.Enabled)
	}
	// Runtime checked builders all receive the strict canonical environment.
	t.Setenv(hunterESPICVSetting.Environment, "0")
	for _, name := range []string{"generic", "dns", "tls", "http", "email", "radius", "voip"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(name, ""))
		require.NoError(t, err, name)
		require.Zero(t, config.ESPConfig.ICVSize, name)
	}
	// Invalid controls fail even when ESP is omitted, before debug/store setup.
	for _, raw := range []string{"null", "7", "true", `"PRIVATE-invalid"`} {
		t.Run(raw, func(t *testing.T) {
			v, localFlags := hunterESPICVFixture(t)
			*viper.GetViper(), eventPolicyFlags = *v, localFlags
			root := filepath.Join(t.TempDir(), "not-created")
			loadEventSpoolAgeYAML(t, viper.GetViper(), "esp_icv_size: "+raw+"\nhunter:\n  debug_listen: 0.0.0.0:0\n  events:\n    spool:\n      dir: "+root+"\n")
			for _, cmd := range []*cobra.Command{HuntCmd, dnsHuntCmd, tlsHuntCmd, httpHuntCmd, emailHuntCmd, radiusHuntCmd, voipHuntCmd} {
				err := HuntCmd.PersistentPreRunE(cmd, nil)
				require.ErrorContains(t, err, "esp_icv_size")
				require.NotContains(t, err.Error(), "PRIVATE")
			}
			_, err := os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
