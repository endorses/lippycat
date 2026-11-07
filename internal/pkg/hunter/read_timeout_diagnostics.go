//go:build hunter || all

package hunter

import "github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"

// ReadTimeoutDiagnostics contains only safe numeric capture configuration.
// EffectiveConfiguredMS is not an observation of OS read/wakeup timing.
type ReadTimeoutDiagnostics struct {
	RequestedMS           *int
	EffectiveConfiguredMS *int
	Units                 string
	Scope                 string
	Status                string
}

// CaptureReadTimeoutDiagnostics reports configured source selection, not
// observed backend classification or activation (including custom providers).
func (h *Hunter) CaptureReadTimeoutDiagnostics() ReadTimeoutDiagnostics {
	result := ReadTimeoutDiagnostics{Units: "milliseconds", Scope: "live-libpcap", Status: "legacy-global"}
	if h.config.ReadTimeoutMS != nil {
		requested := *h.config.ReadTimeoutMS
		result.RequestedMS = &requested
		effective := requested
		if effective == 0 {
			effective = pcaptypes.DefaultPcapReadTimeoutMS
		}
		result.EffectiveConfiguredMS = &effective
		result.Status = "configured"
	}
	if len(h.config.OfflineFiles) != 0 {
		result.Scope = "offline-file"
		result.Status = "inapplicable"
		result.EffectiveConfiguredMS = nil
	}
	return result
}
