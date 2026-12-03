//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapTLSConfigFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "tls"}
	for _, setting := range []struct{ key, flag, env, defaultValue string }{
		{tapTLSPortsSetting.Key, tapTLSPortsSetting.Flag, tapTLSPortsSetting.Environment, tapTLSPortsSetting.Default},
		{tapTLSSNISetting.Key, tapTLSSNISetting.Flag, tapTLSSNISetting.Environment, ""},
		{tapTLSSNIFileSetting.Key, tapTLSSNIFileSetting.Flag, tapTLSSNIFileSetting.Environment, ""},
	} {
		t.Setenv(setting.env, "")
		require.NoError(t, os.Unsetenv(setting.env))
		cmd.Flags().String(setting.flag, setting.defaultValue, "")
		require.NoError(t, v.BindPFlag(setting.key, cmd.Flags().Lookup(setting.flag)))
	}
	t.Setenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES"))
	return v, cmd
}
func tapTLSReadYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestTapTLSConfigUsesOneSelectedPortListForCaptureAndNativeFraming(t *testing.T) {
	v, cmd := tapTLSConfigFixture(t)
	cfg, err := resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{443}, cfg.Ports)
	tapTLSReadYAML(t, v, "tap:\n  tls:\n    ports: '18443,19443'\n    sni_pattern: '*.example.test'\nevents:\n  reassembly:\n    max_retained_bytes: 2097152\n")
	before := v.AllSettings()
	cfg, err = resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18443, 19443}, cfg.Ports)
	require.Equal(t, []uint16{18443, 19443}, cfg.Native.Ports)
	require.Equal(t, uint64(2097152), cfg.Native.MaxBytes)
	require.Equal(t, eventanalysis.DefaultMaxConnections, cfg.Native.MaxSessions)
	require.Equal(t, eventanalysis.DefaultConnectionIdleTimeout, cfg.Native.MaxAge)
	require.Equal(t, eventanalysis.MaxReassembledApplicationBytes, cfg.Native.MaxApplicationBytes)
	require.Equal(t, "(port 18443 or port 19443) and tcp", tls.NewFilterBuilder().Build(tls.FilterConfig{Ports: cfg.Ports}))
	require.Equal(t, before, v.AllSettings())
	t.Setenv(tapTLSPortsSetting.Environment, "20443")
	t.Setenv(tapTLSSNISetting.Environment, "environment.example.test")
	cfg, err = resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{20443}, cfg.Ports)
	require.Equal(t, []string{"environment.example.test"}, cfg.Selectors.SNIPatterns)
	require.NoError(t, cmd.Flags().Set("tls-port", "21443"))
	require.NoError(t, cmd.Flags().Set("sni", ""))
	t.Setenv(tapTLSPortsSetting.Environment, "SECRET-bad-port")
	cfg, err = resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{21443}, cfg.Ports)
	require.Empty(t, cfg.Selectors.SNIPatterns, "explicit empty local selector overrides lower positive sources")
}

func TestTapTLSConfigRejectsInvalidSelectedValuesWithoutCoercion(t *testing.T) {
	for _, raw := range []string{"443", "null", "true", "[]", "{}"} {
		t.Run(raw, func(t *testing.T) {
			v, cmd := tapTLSConfigFixture(t)
			tapTLSReadYAML(t, v, "tap:\n  tls:\n    ports: "+raw+"\n")
			_, err := resolveTapTLSConfig(v, cmd.Flags())
			require.ErrorContains(t, err, tapTLSPortsSetting.Key)
			t.Setenv(tapTLSPortsSetting.Environment, "18443")
			cfg, err := resolveTapTLSConfig(v, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, []int{18443}, cfg.Ports)
		})
	}
	for _, key := range []string{"sni_pattern", "sni_file"} {
		v, cmd := tapTLSConfigFixture(t)
		tapTLSReadYAML(t, v, "tap:\n  tls:\n    "+key+": []\n")
		_, err := resolveTapTLSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, "tap.tls."+key)
	}
	for _, raw := range []string{"", " ", "0", "65536", "+443", "443,", "443,0443", "443,443", "４４３", "SECRET-port", strings.Repeat("9", 100)} {
		v, cmd := tapTLSConfigFixture(t)
		require.NoError(t, cmd.Flags().Set("tls-port", raw))
		_, err := resolveTapTLSConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapTLSPortsSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
}

func TestTapTLSConfigValidatesBeforeSelectorIOAndDebugSetup(t *testing.T) {
	for _, setting := range []string{"ports", "sni", "bytes"} {
		t.Run(setting, func(t *testing.T) {
			v, cmd := tapTLSConfigFixture(t)
			require.NoError(t, cmd.Flags().Set("sni-file", filepath.Join(t.TempDir(), "must-not-be-opened")))
			switch setting {
			case "ports":
				require.NoError(t, cmd.Flags().Set("tls-port", "SECRET-port"))
			case "sni":
				require.NoError(t, cmd.Flags().Set("sni", "."))
			case "bytes":
				v.Set("events.reassembly.max_retained_bytes", 1)
			}
			previous, previousCmd := *viper.GetViper(), tlsTapCmd
			t.Cleanup(func() { *viper.GetViper(), tlsTapCmd = previous, previousCmd })
			*viper.GetViper(), tlsTapCmd = *v, cmd
			viper.Set("tap.debug_listen", "0.0.0.0:0")
			before := viper.AllSettings()
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "must-not-be-opened")
			require.NotContains(t, err.Error(), "debug")
			require.Equal(t, before, viper.AllSettings())
		})
	}
}

func TestTapTLSCommandSnapshotsValidatedFileSelectorsWithoutGlobalMutation(t *testing.T) {
	v, cmd := tapTLSConfigFixture(t)
	path := filepath.Join(t.TempDir(), "sni.txt")
	require.NoError(t, os.WriteFile(path, []byte("# examples\nfile.example.test\n"), 0600))
	require.NoError(t, cmd.Flags().Set("sni-file", path))
	require.NoError(t, cmd.Flags().Set("sni", "direct.example.test"))
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *v
	viper.Set("tls.sni_pattern", "unrelated.example.test")
	before := viper.AllSettings()
	require.NoError(t, prepareTapTLSCommand(cmd))
	require.NoError(t, os.WriteFile(path, []byte("changed.example.test\n"), 0600))
	cfg, err := tapTLSCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, []string{"direct.example.test", "file.example.test"}, cfg.Selectors.SNIPatterns)
	require.Equal(t, before, viper.AllSettings())
}

func TestTapTLSExplicitSelectorFileCannotSilentlyRemovePositiveRestriction(t *testing.T) {
	for _, contents := range []string{"# empty\n", ".\n"} {
		v, cmd := tapTLSConfigFixture(t)
		path := filepath.Join(t.TempDir(), "sni.txt")
		require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
		require.NoError(t, cmd.Flags().Set("sni-file", path))
		cfg, err := resolveTapTLSConfig(v, cmd.Flags())
		require.NoError(t, err)
		_, err = cfg.loadSelectors()
		require.Error(t, err)
	}
}

func TestTapTLSSNIFilePrecedenceAndExplicitDisable(t *testing.T) {
	v, cmd := tapTLSConfigFixture(t)
	tapTLSReadYAML(t, v, "tap:\n  tls:\n    sni_file: 'selected-file.txt'\n    sni_pattern: '*.example.test'\n")
	cfg, err := resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, "selected-file.txt", cfg.SNIFile)
	t.Setenv(tapTLSSNIFileSetting.Environment, "environment-file.txt")
	cfg, err = resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, "environment-file.txt", cfg.SNIFile)
	require.NoError(t, cmd.Flags().Set("sni-file", ""))
	t.Setenv(tapTLSSNIFileSetting.Environment, "SECRET-invalid\x01")
	cfg, err = resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Empty(t, cfg.SNIFile)
	cfg, err = cfg.loadSelectors()
	require.NoError(t, err, "disabled file must not be opened")
	require.Equal(t, []string{"*.example.test"}, cfg.Selectors.SNIPatterns, "disabling the file source preserves the independent command pattern")
}

func TestTapTLSIgnoresDottedEnvironment(t *testing.T) {
	v, cmd := tapTLSConfigFixture(t)
	v.AutomaticEnv()
	t.Setenv("TAP.TLS.PORTS", "28443")
	t.Setenv("TAP.TLS.SNI_PATTERN", "ignored.example.test")
	t.Setenv("TAP.TLS.SNI_FILE", "ignored-patterns")
	c, err := resolveTapTLSConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{443}, c.Ports)
	require.Equal(t, []uint16{443}, c.Native.Ports)
	require.Empty(t, c.Selectors.SNIPatterns)
	require.Empty(t, c.SNIFile)
}
