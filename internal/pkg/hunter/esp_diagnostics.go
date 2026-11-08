//go:build hunter || all

package hunter

// ESPDiagnostics describes configured normalization policy, not observed cipher,
// integrity validation, successful decapsulation, or source activation.
type ESPDiagnostics struct {
	Enabled            *bool
	Mode               string
	ConfiguredICVBytes *int
	ICVPolicy          string
	Units              string
	Scope              string
	Status             string
}

// CaptureESPDiagnostics reads only the owned typed candidate. Legacy embedders
// without that candidate report unavailable values instead of reading globals.
func (h *Hunter) CaptureESPDiagnostics() ESPDiagnostics {
	result := ESPDiagnostics{Mode: "unavailable", ICVPolicy: "unavailable", Units: "bytes", Scope: "capture-normalization", Status: "legacy-global"}
	if h.config.ESPConfig == nil {
		return result
	}
	config := *h.config.ESPConfig
	result.Enabled = &config.Enabled
	result.ConfiguredICVBytes = &config.ICVSize
	result.Status = "configured"
	result.Mode = "disabled"
	if config.Enabled {
		result.Mode = "content-heuristic"
		if config.Explicit {
			result.Mode = "explicit-null"
		}
	}
	result.ICVPolicy = "fixed"
	if config.ICVSize == -1 {
		result.ICVPolicy = "automatic"
	}
	return result
}
