package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestGPUSelectionAcrossLayersAndRoles(t *testing.T) {
	for _, role := range []string{"hunter", "tap"} {
		t.Run(role, func(t *testing.T) {
			v := viper.New()
			v.AutomaticEnv()
			v.SetConfigType("yaml")
			cmd := &cobra.Command{Use: role}
			var bound GPUSelection
			RegisterGPUSelectionFlags(cmd, role, &bound.EnableVoIPFilter, &bound.GPUBackend, &bound.GPUBatchSize)
			s := gpuSettingsForRole(role)
			for _, name := range []struct{ key, flag, env string }{
				{s.enabled.Key, s.enabled.Flag, s.enabled.Environment},
				{s.backend.Key, s.backend.Flag, s.backend.Environment},
				{s.batch.Key, s.batch.Flag, s.batch.Environment},
			} {
				require.NoError(t, v.BindPFlag(name.key, cmd.PersistentFlags().Lookup(name.flag)))
				t.Setenv(name.env, "")
				require.NoError(t, os.Unsetenv(name.env))
				t.Setenv(strings.ToUpper(name.key), "PRIVATE-alias")
				t.Setenv("LIPPYCAT_"+strings.ToUpper(name.key), "PRIVATE-alias")
			}
			read := func(want GPUSelection, present bool) {
				t.Helper()
				got, explicit, err := ResolveGPUSelection(v, cmd.PersistentFlags(), role)
				require.NoError(t, err)
				require.Equal(t, want, got)
				require.Equal(t, present, explicit)
			}
			read(GPUSelection{GPUBackend: "auto", GPUBatchSize: 100}, false)
			require.NoError(t, v.ReadConfig(strings.NewReader(role+":\n  voip_filter:\n    enabled: true\n    gpu_backend: cuda\n    gpu_batch_size: '013'\n")))
			read(GPUSelection{EnableVoIPFilter: true, GPUBackend: "cuda", GPUBatchSize: 13}, true)
			t.Setenv(s.enabled.Environment, "FaLsE")
			t.Setenv(s.backend.Environment, "cpu-simd")
			t.Setenv(s.batch.Environment, "0")
			read(GPUSelection{GPUBackend: "cpu-simd"}, true)
			require.NoError(t, cmd.ParseFlags([]string{"--enable-voip-filter", "-g", "opencl", "--gpu-batch-size=010"}))
			t.Setenv(s.enabled.Environment, "PRIVATE-env")
			t.Setenv(s.backend.Environment, "PRIVATE-env")
			t.Setenv(s.batch.Environment, "PRIVATE-env")
			read(GPUSelection{EnableVoIPFilter: true, GPUBackend: "opencl", GPUBatchSize: 10}, true)
			for _, flag := range []string{"--enable-voip-filter=1", "--enable-voip-filter=PRIVATE-input", "--gpu-batch-size=+2", "--gpu-batch-size=0x10", "--gpu-batch-size=PRIVATE-input"} {
				err := cmd.ParseFlags([]string{flag})
				require.Error(t, err)
				err = cmd.FlagErrorFunc()(cmd, err)
				require.ErrorContains(t, err, role+".voip_filter.")
				require.NotContains(t, err.Error(), "PRIVATE")
			}
			read(GPUSelection{EnableVoIPFilter: true, GPUBackend: "opencl", GPUBatchSize: 10}, true)
		})
	}
}

func TestGPUSelectionNullAndExplicitEmpty(t *testing.T) {
	s := gpuSettingsForRole("hunter")
	for _, tc := range []struct{ leaf, env, valid string }{
		{"enabled", s.enabled.Environment, "false"},
		{"gpu_backend", s.backend.Environment, "auto"},
		{"gpu_batch_size", s.batch.Environment, "0"},
	} {
		t.Run(tc.leaf, func(t *testing.T) {
			v := viper.New()
			config := filepath.Join(t.TempDir(), "selection.yaml")
			require.NoError(t, os.WriteFile(config, []byte("hunter:\n  voip_filter:\n    "+tc.leaf+": null\n"), 0600))
			require.NoError(t, LoadConfigFile(v, config))
			t.Setenv(tc.env, "")
			require.NoError(t, os.Unsetenv(tc.env))
			_, _, err := ResolveGPUSelection(v, nil, "hunter")
			require.ErrorContains(t, err, "hunter.voip_filter."+tc.leaf)
			t.Setenv(tc.env, "")
			_, _, err = ResolveGPUSelection(v, nil, "hunter")
			require.ErrorContains(t, err, "hunter.voip_filter."+tc.leaf)
			t.Setenv(tc.env, tc.valid)
			_, explicit, err := ResolveGPUSelection(v, nil, "hunter")
			require.NoError(t, err)
			require.True(t, explicit)
		})
	}
}
