//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestGPUConfigurationRejectsInvalidSourcesBeforeDebugActivation(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct{ yaml, want string }{
		{"gpu_backend: SECRET-unknown", "gpu_backend"},
		{"gpu_backend: 17", "gpu_backend"},
		{"gpu_backend: null", "gpu_backend"},
		{"gpu_backend: ''", "gpu_backend"},
		{"enabled: 1", "enabled"},
		{"gpu_batch_size: -1", "gpu_batch_size"},
		{"gpu_batch_size: 1.5", "gpu_batch_size"},
	} {
		viper.Reset()
		eventPolicyFlags = pflag.NewFlagSet("selection", pflag.ContinueOnError)
		path := filepath.Join(t.TempDir(), "hunter.yaml")
		require.NoError(t, os.WriteFile(path, []byte("hunter:\n  debug_listen: 0.0.0.0:0\n  voip_filter:\n    "+tc.yaml+"\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug")
	}
}

func TestCheckedGPUConfigReachesSupportedRuntimeAndRejectsOtherProtocols(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	viper.Reset()
	eventPolicyFlags = pflag.NewFlagSet("selection", pflag.ContinueOnError)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("hunter:\n  voip_filter:\n    enabled: true\n    gpu_backend: cpu-simd\n    gpu_batch_size: 23\n")))
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	require.True(t, config.EnableVoIPFilter)
	require.Equal(t, "cpu-simd", config.GPUBackend)
	require.Equal(t, 23, config.GPUBatchSize)
	for _, protocol := range []string{"dns", "tls", "http", "email", "radius"} {
		_, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
		require.ErrorContains(t, err, "unsupported by the selected protocol")
	}
	_, err = buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.NoError(t, err)
	// Unsupported protocol rejection must also precede the debug listener.
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err = HuntCmd.PersistentPreRunE(dnsHuntCmd, nil)
	require.ErrorContains(t, err, "unsupported by the selected protocol")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterEnvironmentOnlyGPUSelectionReachesRuntime(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	viper.Reset()
	viper.AutomaticEnv()
	eventPolicyFlags = pflag.NewFlagSet("selection", pflag.ContinueOnError)
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_ENABLED", "true")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BACKEND", "cpu-simd")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE", "012")
	for _, protocol := range []string{"generic", "voip"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
		require.NoError(t, err)
		require.True(t, config.EnableVoIPFilter)
		require.Equal(t, "cpu-simd", config.GPUBackend)
		require.Equal(t, 12, config.GPUBatchSize)
	}
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_ENABLED", "false")
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE", "000")
	for _, protocol := range []string{"generic", "voip"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
		require.NoError(t, err)
		require.Equal(t, protocol == "voip", config.EnableVoIPFilter)
		require.Zero(t, config.GPUBatchSize)
		require.Equal(t, "cpu-simd", config.GPUBackend)
	}
	for _, protocol := range []string{"dns", "tls", "http", "email", "radius"} {
		_, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, ""))
		require.ErrorContains(t, err, "unsupported by the selected protocol")
	}
	t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE", "PRIVATE-malformed")
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
	require.ErrorContains(t, err, "gpu_batch_size")
	require.NotContains(t, err.Error(), "PRIVATE")
	require.NotContains(t, err.Error(), "debug")
}

func TestGPUFlagOverridesFileWithoutChangingOtherSelectedLeaves(t *testing.T) {
	v := viper.New()
	flags := pflag.NewFlagSet("selection", pflag.ContinueOnError)
	flags.String("gpu-backend", "auto", "test")
	v.Set("hunter.voip_filter.enabled", true)
	v.Set("hunter.voip_filter.gpu_backend", "file-invalid")
	v.Set("hunter.voip_filter.gpu_batch_size", 23)
	require.NoError(t, flags.Set("gpu-backend", "cpu-simd"))
	selection, err := cmdutil.ResolveGPUSelectionWithSources(v, flags, "hunter")
	require.NoError(t, err)
	config, err := hunterconfig.ProjectGPUSelection(selection, protocolcatalog.MustLookup("generic").Hunter)
	require.NoError(t, err)
	require.True(t, selection.Explicit)
	require.True(t, config.EnableVoIPFilter)
	require.Equal(t, "cpu-simd", config.GPUBackend)
	require.Equal(t, 23, config.GPUBatchSize)
}
