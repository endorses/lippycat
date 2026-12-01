//go:build tap || all

package tap

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapAutoRotateFixture(t *testing.T, yaml string) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	settings := viper.New()
	flags := pflag.NewFlagSet("tap", pflag.ContinueOnError)
	var enabled bool
	cmdutil.RegisterBoolFlag(flags, &enabled, tapAutoRotateEnabledSetting, "", "")
	require.NoError(t, settings.BindPFlag(tapAutoRotateEnabledSetting.Key, flags.Lookup(tapAutoRotateEnabledSetting.Flag)))
	t.Setenv(tapAutoRotateEnabledSetting.Environment, "")
	require.NoError(t, os.Unsetenv(tapAutoRotateEnabledSetting.Environment))
	for _, setting := range []cmdutil.StringSetting{
		tapAutoRotateOutputDirSetting, tapAutoRotateFilePatternSetting, tapAutoRotateIdleTimeoutSetting, tapAutoRotateMaxSizeSetting,
	} {
		flags.String(setting.Flag, setting.Default, "")
		require.NoError(t, settings.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	path := filepath.Join(t.TempDir(), "tap.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(settings, path))
	return settings, flags
}

func TestTapAutoRotateProfileDefaultsAndExplicitFalse(t *testing.T) {
	settings, flags := tapAutoRotateFixture(t, "{}\n")
	config, err := resolveTapAutoRotateConfig(settings, flags, false)
	require.NoError(t, err)
	require.Nil(t, config)
	config, err = resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	defaults := processor.DefaultAutoRotateConfig()
	defaults.Enabled = true
	require.Equal(t, defaults, config)

	t.Setenv(tapAutoRotateEnabledSetting.Environment, "FaLsE")
	config, err = resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	require.Nil(t, config)
	require.NoError(t, flags.Set(tapAutoRotateEnabledSetting.Flag, "true"))
	config, err = resolveTapAutoRotateConfig(settings, flags, false)
	require.NoError(t, err)
	require.Equal(t, defaults, config)

	settings, flags = tapAutoRotateFixture(t, "tap:\n  auto_rotate_pcap:\n    enabled: false\n    max_size: PRIVATE-unused\n")
	config, err = resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	require.Nil(t, config)
	t.Setenv(tapAutoRotateEnabledSetting.Environment, "true")
	require.NoError(t, flags.Set(tapAutoRotateEnabledSetting.Flag, "false"))
	config, err = resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	require.Nil(t, config)
}

func TestTapAutoRotateSelectedConfigAndPrecedence(t *testing.T) {
	settings, flags := tapAutoRotateFixture(t, `tap:
  auto_rotate_pcap:
    enabled: true
    output_dir: './capture/from-file'
    file_pattern: 'file-{timestamp}.pcap'
    idle_timeout: '90s'
    max_size: '2m'
`)
	fromFile, err := resolveTapAutoRotateConfig(settings, flags, false)
	require.NoError(t, err)
	require.Equal(t, "./capture/from-file", fromFile.OutputDir)
	require.Equal(t, "file-{timestamp}.pcap", fromFile.FilePattern)
	require.Equal(t, 90*time.Second, fromFile.MaxIdleTime)
	require.EqualValues(t, 2<<20, fromFile.MaxFileSize)

	fromEnvDir := filepath.Join(t.TempDir(), "rotation", "from-env")
	t.Setenv(tapAutoRotateOutputDirSetting.Environment, fromEnvDir)
	t.Setenv(tapAutoRotateFilePatternSetting.Environment, "env-{timestamp}.pcap")
	t.Setenv(tapAutoRotateIdleTimeoutSetting.Environment, "2m")
	t.Setenv(tapAutoRotateMaxSizeSetting.Environment, "1G")
	fromEnv, err := resolveTapAutoRotateConfig(settings, flags, false)
	require.NoError(t, err)
	require.Equal(t, fromEnvDir, fromEnv.OutputDir)
	require.NoDirExists(t, fromEnvDir, "preflight does not create the output directory")
	require.Equal(t, "env-{timestamp}.pcap", fromEnv.FilePattern)
	require.Equal(t, 2*time.Minute, fromEnv.MaxIdleTime)
	require.EqualValues(t, 1<<30, fromEnv.MaxFileSize)

	require.NoError(t, flags.Set(tapAutoRotateOutputDirSetting.Flag, "./capture/from-flag"))
	require.NoError(t, flags.Set(tapAutoRotateFilePatternSetting.Flag, `subdir/flag\literal-{timestamp}.pcap`))
	require.NoError(t, flags.Set(tapAutoRotateIdleTimeoutSetting.Flag, "0s"))
	require.NoError(t, flags.Set(tapAutoRotateMaxSizeSetting.Flag, "0"))
	fromFlags, err := resolveTapAutoRotateConfig(settings, flags, false)
	require.NoError(t, err)
	require.Equal(t, "./capture/from-flag", fromFlags.OutputDir)
	require.Equal(t, `subdir/flag\literal-{timestamp}.pcap`, fromFlags.FilePattern)
	require.Zero(t, fromFlags.MaxIdleTime)
	require.Zero(t, fromFlags.MaxFileSize)
	require.Equal(t, 90*time.Second, fromFile.MaxIdleTime)
	require.Equal(t, fromEnvDir, fromEnv.OutputDir)
}

func TestTapAutoRotateRejectsMalformedSelectedValues(t *testing.T) {
	for _, tc := range []struct{ field, yaml string }{
		{"enabled", "1"},
		{"enabled", "null"},
		{"output_dir", "[]"},
		{"output_dir", "''"},
		{"file_pattern", "null"},
		{"file_pattern", "''"},
		{"file_pattern", `"PRIVATE\0.pcap"`},
		{"idle_timeout", "1"},
		{"idle_timeout", "'-1s'"},
		{"idle_timeout", "'0.2ns'"},
		{"idle_timeout", "'2562048h'"},
		{"max_size", "1024"},
		{"max_size", "'12PRIVATE'"},
		{"max_size", "'8388608T'"},
	} {
		t.Run(tc.field+"/"+tc.yaml, func(t *testing.T) {
			settings, flags := tapAutoRotateFixture(t, "tap:\n  auto_rotate_pcap:\n    "+tc.field+": "+tc.yaml+"\n")
			config, err := resolveTapAutoRotateConfig(settings, flags, true)
			require.ErrorContains(t, err, "tap.auto_rotate_pcap."+tc.field)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.Nil(t, config)
		})
	}
	settings, flags := tapAutoRotateFixture(t, "tap:\n  auto_rotate_pcap:\n    max_size: []\n")
	t.Setenv(tapAutoRotateMaxSizeSetting.Environment, "1K")
	config, err := resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	require.EqualValues(t, 1<<10, config.MaxFileSize)
	t.Setenv(tapAutoRotateMaxSizeSetting.Environment, "PRIVATE-invalid")
	require.NoError(t, flags.Set(tapAutoRotateMaxSizeSetting.Flag, "2K"))
	config, err = resolveTapAutoRotateConfig(settings, flags, true)
	require.NoError(t, err)
	require.EqualValues(t, 2<<10, config.MaxFileSize)
}

func TestTapAutoRotateMaxSizeChecksDecimalAndBinaryUnits(t *testing.T) {
	for _, tc := range []struct {
		text string
		want int64
	}{
		{"0", 0}, {"0m", 0}, {"010", 10}, {"2k", 2 << 10}, {"2M", 2 << 20},
		{"2g", 2 << 30}, {"2T", 2 << 40}, {"9223372036854775807", math.MaxInt64},
		{"8388607T", (1<<23 - 1) << 40},
	} {
		value, err := parseTapAutoRotateMaxSize(tc.text)
		require.NoError(t, err, tc.text)
		require.Equal(t, tc.want, value, tc.text)
	}
	for _, text := range []string{"", "-1", "+1", "1KiB", "1.5M", " 1T", "1 M", "0x10", "K", "9223372036854775808", "8388608T"} {
		_, err := parseTapAutoRotateMaxSize(text)
		require.ErrorContains(t, err, tapAutoRotateMaxSizeSetting.Key, text)
	}
}
