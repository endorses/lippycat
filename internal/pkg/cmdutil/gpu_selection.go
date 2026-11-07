package cmdutil

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// GPUSelection holds the checked protocol-neutral acceleration settings.
type GPUSelection struct {
	EnableVoIPFilter bool
	GPUBackend       string
	GPUBatchSize     int
}

// ResolveGPUSelection validates configuration on every build, including builds without CUDA flags.
// CPU-SIMD remains available without CUDA; CUDA flags stay build-specific.
func ResolveGPUSelection(v *viper.Viper, flags *pflag.FlagSet, role string) (GPUSelection, error) {
	enabled, err := (BoolSetting{Key: role + ".voip_filter.enabled", Flag: "enable-voip-filter"}).Resolve(v, flags)
	if err != nil {
		return GPUSelection{}, err
	}
	backend, err := (StringSetting{Key: role + ".voip_filter.gpu_backend", Flag: "gpu-backend", Default: "auto"}).Resolve(v, flags)
	if err != nil {
		return GPUSelection{}, err
	}
	// Unlike the native zero value, an explicitly empty command/file enum is
	// not an omitted setting.
	if backend == "" {
		return GPUSelection{}, fmt.Errorf("%s.voip_filter.gpu_backend must be auto, cuda, opencl, or cpu-simd", role)
	}
	if err := gpuaccel.ValidateBackend(backend); err != nil {
		return GPUSelection{}, fmt.Errorf("%s.voip_filter.gpu_backend: %w", role, err)
	}
	batch, err := (CountSetting{Key: role + ".voip_filter.gpu_batch_size", Flag: "gpu-batch-size", Default: 100}).Resolve(v, flags)
	if err != nil {
		return GPUSelection{}, err
	}
	return GPUSelection{EnableVoIPFilter: enabled, GPUBackend: backend, GPUBatchSize: batch}, nil
}

func GPUSelectionExplicit(v *viper.Viper, flags *pflag.FlagSet, role string) bool {
	for _, leaf := range []struct{ key, flag string }{
		{role + ".voip_filter.enabled", "enable-voip-filter"},
		{role + ".voip_filter.gpu_backend", "gpu-backend"},
		{role + ".voip_filter.gpu_batch_size", "gpu-batch-size"},
	} {
		if v.IsSet(leaf.key) || (flags != nil && flags.Lookup(leaf.flag) != nil && flags.Changed(leaf.flag)) {
			return true
		}
	}
	return false
}
