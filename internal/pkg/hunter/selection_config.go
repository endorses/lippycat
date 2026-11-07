//go:build hunter || all

package hunter

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
)

// Check selection syntax before opening stores or consulting capture providers.
// Device availability and backend availability remain activation concerns.
func normalizeCaptureSelection(config Config) (Config, error) {
	names, err := capture.NormalizeLiveInterfaceNames(config.Interfaces)
	if err != nil {
		return Config{}, err
	}
	config.Interfaces = names
	if err := gpuaccel.ValidateBackend(config.GPUBackend); err != nil {
		return Config{}, fmt.Errorf("hunter.voip_filter.gpu_backend: %w", err)
	}
	if config.GPUBatchSize < 0 {
		return Config{}, errors.New("hunter.voip_filter.gpu_batch_size must be non-negative (0 retains the omitted native default)")
	}
	if config.PatternAlgorithm == "" {
		config.PatternAlgorithm = gpuaccel.PatternAlgorithmAuto
	}
	switch config.PatternAlgorithm {
	case gpuaccel.PatternAlgorithmAuto, gpuaccel.PatternAlgorithmLinear, gpuaccel.PatternAlgorithmAhoCorasick:
	default:
		return Config{}, errors.New("voip.pattern_algorithm must be auto, linear or aho-corasick")
	}
	return config, nil
}
