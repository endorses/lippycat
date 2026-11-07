package gpuaccel

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInvalidBackendFailsWithoutChangingRequestedConfig(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		config := DefaultGPUConfig()
		config.Enabled, config.Backend = enabled, "sensitive-unknown"
		accelerator, err := NewGPUAccelerator(config)
		require.Nil(t, accelerator)
		require.ErrorIs(t, err, ErrInvalidBackend)
		require.NotContains(t, err.Error(), config.Backend)
		require.Equal(t, enabled, config.Enabled)
	}
}

func TestBackendValidationPreservesOmissionAndKnownRuntimeFallbacks(t *testing.T) {
	for _, backend := range []string{"", "auto", "cuda", "opencl", "cpu-simd"} {
		require.NoError(t, ValidateBackend(backend))
	}
	config := DefaultGPUConfig()
	config.Backend = "cpu-simd"
	accelerator, err := NewGPUAccelerator(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, accelerator.Close()) })
	require.True(t, accelerator.IsEnabled())
	require.Contains(t, accelerator.GetBackendName(), "cpu-simd")
}
