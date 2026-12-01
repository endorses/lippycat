//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapAutoRotatePreflightFixture(t *testing.T, cmd *cobra.Command, input string) {
	t.Helper()
	previousViper, previousFlags, previousContext := *viper.GetViper(), filterStoreFlags, cmd.Context()
	t.Cleanup(func() {
		*viper.GetViper(), filterStoreFlags = previousViper, previousFlags
		cmd.SetContext(previousContext)
	})
	*viper.GetViper() = *viper.New()
	filterStoreFlags = TapCmd.PersistentFlags()
	for _, key := range []string{
		"LIPPYCAT_TAP_AUTO_ROTATE_PCAP_ENABLED", "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_OUTPUT_DIR",
		"LIPPYCAT_TAP_AUTO_ROTATE_PCAP_FILE_PATTERN", "LIPPYCAT_TAP_AUTO_ROTATE_PCAP_IDLE_TIMEOUT",
		"LIPPYCAT_TAP_AUTO_ROTATE_PCAP_MAX_SIZE",
	} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	t.Setenv("LC_PPROF_ADDR", "")
	path := filepath.Join(t.TempDir(), "tap.yaml")
	require.NoError(t, os.WriteFile(path, []byte(input), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
}

func TestTapAutoRotateRejectsOversizeBeforeDebugStartup(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			tapAutoRotatePreflightFixture(t, cmd, `tap:
  insecure: true
  debug_listen: '0.0.0.0:0'
  auto_rotate_pcap:
    enabled: true
    max_size: '9223372036854775807T'
`)
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, "tap.auto_rotate_pcap.max_size")
			require.NotContains(t, err.Error(), "9223372036854775807T")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestTapAutoRotateUsesPreparedConfigurationAndProtocolDefaults(t *testing.T) {
	for _, tc := range []struct {
		name           string
		defaultEnabled bool
	}{
		{"tap", false}, {"voip", false}, {"radius", false},
		{"dns", true}, {"http", true}, {"tls", true}, {"email", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: tc.name}
			tapAutoRotatePreflightFixture(t, cmd, `tap:
  auto_rotate_pcap:
    output_dir: './preset'
    file_pattern: 'preset-{timestamp}.pcap'
    max_size: '1M'
`)
			require.NoError(t, prepareTapAutoRotate(cmd))
			t.Setenv("LIPPYCAT_TAP_AUTO_ROTATE_PCAP_ENABLED", "true")
			t.Setenv("LIPPYCAT_TAP_AUTO_ROTATE_PCAP_OUTPUT_DIR", "./changed")
			config, err := tapAutoRotateCommandConfig(cmd)
			require.NoError(t, err)
			if !tc.defaultEnabled {
				require.Nil(t, config)
				return
			}
			require.NotNil(t, config)
			require.Equal(t, "./preset", config.OutputDir)
			require.Equal(t, "preset-{timestamp}.pcap", config.FilePattern)
			require.EqualValues(t, 1<<20, config.MaxFileSize)
			config.OutputDir = "./mutated"
			again, err := tapAutoRotateCommandConfig(cmd)
			require.NoError(t, err)
			require.Equal(t, "./preset", again.OutputDir)
		})
	}
}
