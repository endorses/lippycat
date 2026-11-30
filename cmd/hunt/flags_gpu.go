//go:build (hunter || all) && cuda

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	enableVoIPFilter bool
	gpuBackend       string
	gpuBatchSize     int
)

const consumesGPUConfig = true

// RegisterGPUFlags adds GPU-related flags to the command.
func RegisterGPUFlags(cmd *cobra.Command) {
	cmdutil.RegisterGPUSelectionFlags(cmd, "hunter", &enableVoIPFilter, &gpuBackend, &gpuBatchSize)
}

// BindGPUViperFlags binds GPU flags to viper for config file support.
func BindGPUViperFlags(cmd *cobra.Command) {
	_ = viper.BindPFlag("hunter.voip_filter.enabled", cmd.PersistentFlags().Lookup("enable-voip-filter"))
	_ = viper.BindPFlag("hunter.voip_filter.gpu_backend", cmd.PersistentFlags().Lookup("gpu-backend"))
	_ = viper.BindPFlag("hunter.voip_filter.gpu_batch_size", cmd.PersistentFlags().Lookup("gpu-batch-size"))
}

// GPUConfig holds GPU-related configuration for the hunter.
type GPUConfig struct {
	EnableVoIPFilter bool
	GPUBackend       string
	GPUBatchSize     int
}

// GetGPUConfig returns GPU configuration from flags/viper.
func GetGPUConfig() GPUConfig {
	return GPUConfig{
		EnableVoIPFilter: cmdutil.GetBoolConfig("hunter.voip_filter.enabled", enableVoIPFilter),
		GPUBackend:       cmdutil.GetStringConfig("hunter.voip_filter.gpu_backend", gpuBackend),
		GPUBatchSize:     cmdutil.GetIntConfig("hunter.voip_filter.gpu_batch_size", gpuBatchSize),
	}
}
