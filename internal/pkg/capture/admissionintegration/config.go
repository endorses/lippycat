package admissionintegration

import (
	"fmt"
	"runtime"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
)

// ValidateConfig checks the existing session representation before allocating
// metadata or loading backend resources. Disabled admission keeps its ordinary
// full-width userspace configuration; this does not enable admission implicitly.
func ValidateConfig(config mediaadmission.Config) error {
	if err := config.Validate(); err != nil {
		return err
	}
	if !config.Enabled {
		return nil
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("RTP eBPF media admission requires Linux")
	}
	if config.EndpointCapacity > 1<<30 || config.ShadowEvidenceCapacity > 1<<24 {
		return fmt.Errorf("admission map/evidence capacity exceeds supported representation")
	}
	for _, domain := range config.InterfaceDomains {
		if domain >= 4096 {
			return fmt.Errorf("admission domain must be below 4096")
		}
	}
	if uint64(config.ShadowEvidenceCapacity)*512 > 1<<31 {
		return fmt.Errorf("admission evidence capacity exceeds ring-buffer representation")
	}
	return nil
}
