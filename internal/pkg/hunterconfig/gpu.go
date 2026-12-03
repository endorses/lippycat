package hunterconfig

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
)

// ProjectGPUSelection returns the startup configuration before device selection.
func ProjectGPUSelection(selection cmdutil.GPUSelectionResolution, protocol protocolcatalog.HunterSpec) (cmdutil.GPUSelection, error) {
	if selection.Explicit && !protocol.UseGPUConfig {
		return cmdutil.GPUSelection{}, fmt.Errorf("hunter.voip_filter settings are unsupported by the selected protocol")
	}
	var config cmdutil.GPUSelection
	if protocol.UseGPUConfig && (gpuaccel.CUDACompiled || selection.Explicit) {
		config = selection.Requested
	}
	config.EnableVoIPFilter = protocol.EnableVoIPFilter || config.EnableVoIPFilter
	return config, nil
}
