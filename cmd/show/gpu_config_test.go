//go:build cli || all

package show

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/gpuaccel"

	"github.com/stretchr/testify/require"
)

func TestEffectiveHunterGPUSelectionUsesStartupPolicy(t *testing.T) {
	for _, source := range []string{"live", "offline"} {
		t.Run(source+"/invalid", func(t *testing.T) {
			isolatedShowConfig(t)
			t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE", "private-invalid-count")
			for _, protocol := range []string{"common", "voip"} {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
				require.ErrorContains(t, err, "hunter.voip_filter.gpu_batch_size")
				require.NotContains(t, err.Error(), "private-invalid-count")
				require.Empty(t, out)
			}
		})
		t.Run(source+"/unsupported", func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  voip_filter:\n    enabled: false\n")
			for _, protocol := range []string{"dns", "tls", "http", "email", "radius"} {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
				require.ErrorContains(t, err, "hunter.voip_filter settings are unsupported by the selected protocol")
				require.Empty(t, out)
			}
		})
		t.Run(source+"/precedence", func(t *testing.T) {
			isolatedShowConfig(t)
			loadShowConfig(t, "hunter:\n  voip_filter:\n    gpu_backend: private-invalid-backend\n")
			t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BACKEND", "cpu-simd")
			for _, protocol := range []string{"common", "voip"} {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
				require.NoError(t, err)
				require.NotEmpty(t, out)
				require.NotContains(t, out, "private-invalid-backend")
			}
		})
	}
}

func TestShowConfigEffectiveGPUStaticProjection(t *testing.T) {
	for _, source := range []string{"live", "offline"} {
		t.Run(source, func(t *testing.T) {
			isolatedShowConfig(t)
			read := func(protocol string) map[string]map[string]any {
				out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
				require.NoError(t, err)
				_, rows := decodeShowResources(t, out)
				return rows
			}
			const prefix = "hunter.voip_filter."
			for _, protocol := range []string{"common", "voip", "dns"} {
				rows := read(protocol)
				enabled, backend, batch := rows[prefix+"enabled"], rows[prefix+"gpu_backend"], rows[prefix+"gpu_batch_size"]
				for _, row := range []map[string]any{enabled, backend, batch} {
					require.Equal(t, "default", row["source"])
				}
				require.Equal(t, false, enabled["requested"])
				require.Equal(t, "auto", backend["requested"])
				require.Equal(t, json.Number("100"), batch["requested"])
				if protocol == "dns" {
					for _, row := range []map[string]any{enabled, backend, batch} {
						require.Equal(t, "unsupported", row["status"])
						require.Nil(t, row["effective"])
					}
					continue
				}
				require.Equal(t, protocol == "voip", enabled["effective"])
				if protocol == "voip" && gpuaccel.CUDACompiled {
					require.Equal(t, "auto", backend["effective"])
					require.Equal(t, json.Number("100"), batch["effective"])
				} else {
					require.Equal(t, "inactive", backend["status"])
					require.Equal(t, "inactive", batch["status"])
					require.Nil(t, backend["effective"])
					require.Nil(t, batch["effective"])
				}
			}
			loadShowConfig(t, "hunter:\n  voip_filter:\n    enabled: true\n    gpu_backend: cpu-simd\n    gpu_batch_size: 7\n")
			t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_ENABLED", "false")
			t.Setenv("LIPPYCAT_HUNTER_VOIP_FILTER_GPU_BATCH_SIZE", "000")
			for _, protocol := range []string{"common", "voip"} {
				rows := read(protocol)
				enabled, backend, batch := rows[prefix+"enabled"], rows[prefix+"gpu_backend"], rows[prefix+"gpu_batch_size"]
				require.Equal(t, "environment", enabled["source"])
				require.Equal(t, false, enabled["requested"])
				require.Equal(t, protocol == "voip", enabled["effective"])
				require.Equal(t, "cpu-simd", backend["requested"])
				require.Equal(t, "viper", backend["source"])
				require.Equal(t, json.Number("0"), batch["requested"])
				require.Equal(t, "environment", batch["source"])
				require.Equal(t, "packets", batch["unit"])
				if protocol == "voip" {
					require.Equal(t, "cpu-simd", backend["effective"])
					require.Equal(t, json.Number("0"), batch["effective"])
					for _, row := range []map[string]any{backend, batch} {
						require.Equal(t, "active", row["status"])
						require.Equal(t, map[string]any{"availability": "unavailable", "reason": "matcher_not_started"}, row["backend"])
					}
				} else {
					require.Nil(t, backend["effective"])
					require.Nil(t, batch["effective"])
					require.NotContains(t, backend, "backend")
				}
			}
		})
	}
}
