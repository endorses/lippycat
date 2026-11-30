package cmdutil

import (
	"errors"
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// GPUSelection holds the checked protocol-neutral acceleration settings.
type GPUSelection struct {
	EnableVoIPFilter bool
	GPUBackend       string
	GPUBatchSize     int
}

type gpuSettings struct {
	enabled BoolSetting
	backend StringSetting
	batch   CountSetting
}

func gpuSettingsForRole(role string) gpuSettings {
	key := role + ".voip_filter."
	env := "LIPPYCAT_" + strings.ToUpper(role) + "_VOIP_FILTER_"
	return gpuSettings{
		enabled: BoolSetting{Key: key + "enabled", Flag: "enable-voip-filter", Environment: env + "ENABLED"},
		backend: StringSetting{Key: key + "gpu_backend", Flag: "gpu-backend", Environment: env + "GPU_BACKEND", Default: "auto"},
		batch:   CountSetting{Key: key + "gpu_batch_size", Flag: "gpu-batch-size", Environment: env + "GPU_BATCH_SIZE", Default: 100},
	}
}

// RegisterGPUSelectionFlags preserves CUDA's flag types, shorthands and bare
// boolean switch while checking original input before pflag can normalize it.
func RegisterGPUSelectionFlags(cmd *cobra.Command, role string, enabled *bool, backend *string, batch *int) {
	settings := gpuSettingsForRole(role)
	flags := cmd.PersistentFlags()
	RegisterBoolFlag(flags, enabled, settings.enabled, "", "Enable GPU-accelerated VoIP filtering")
	flags.StringVarP(backend, settings.backend.Flag, "g", settings.backend.Default, "GPU backend: 'auto', 'cuda', 'opencl', 'cpu-simd'")
	RegisterCountFlag(flags, batch, settings.batch, "", "Batch size for GPU processing")
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var invalid *pflag.InvalidValueError
		if errors.As(err, &invalid) && (invalid.GetFlag().Name == settings.enabled.Flag || invalid.GetFlag().Name == settings.batch.Flag) {
			return invalid.Unwrap()
		}
		return previous(command, err)
	})
}

// ResolveGPUSelection validates the same settings on every build and reports
// whether a flag, documented environment variable or configuration selected one.
func ResolveGPUSelection(v *viper.Viper, flags *pflag.FlagSet, role string) (GPUSelection, bool, error) {
	s := gpuSettingsForRole(role)
	lookup := *v
	lookup.SetEnvPrefix("LIPPYCAT")
	lookup.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	enabled, enabledSource, err := s.enabled.ResolveWithSource(&lookup, flags)
	if err != nil {
		return GPUSelection{}, false, err
	}
	backend, backendSource, err := s.backend.ResolveWithSource(&lookup, flags)
	if err != nil {
		return GPUSelection{}, false, err
	}
	if backend == "" {
		return GPUSelection{}, false, fmt.Errorf("%s must be auto, cuda, opencl, or cpu-simd", s.backend.Key)
	}
	if err := gpuaccel.ValidateBackend(backend); err != nil {
		return GPUSelection{}, false, fmt.Errorf("%s: %w", s.backend.Key, err)
	}
	batch, batchSource, err := s.batch.ResolveWithSource(&lookup, flags)
	if err != nil {
		return GPUSelection{}, false, err
	}
	// The original owner retains selected-file nulls. A malformed parent
	// can also appear absent to Viper's scalar getters. Check only winning
	// configuration leaves, allowing explicit higher-priority repairs.
	explicit := false
	for _, field := range []struct {
		key    string
		source SettingSource
	}{{s.enabled.Key, enabledSource}, {s.backend.Key, backendSource}, {s.batch.Key, batchSource}} {
		explicit = explicit || field.source != SourceDefault
		if field.source != SourceFlag && field.source != SourceEnvironment {
			_, _, err := selectedNativeSetting(&lookup, field.key)
			if err != nil || SelectedConfigExplicitlyNull(v, field.key) {
				return GPUSelection{}, false, fmt.Errorf("%s requires a non-null value in a configuration object", field.key)
			}
		}
	}
	return GPUSelection{EnableVoIPFilter: enabled, GPUBackend: backend, GPUBatchSize: batch}, explicit, nil
}
