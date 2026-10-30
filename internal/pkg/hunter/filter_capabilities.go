//go:build hunter || all

package hunter

import (
	"fmt"

	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
)

// finalizeFilterCapabilities reconciles the concrete packet path before capture
// opens or registration advertises selectors. An incompatible cached candidate
// fails startup without silently removing its desired selectors.
func (h *Hunter) finalizeFilterCapabilities() (bool, error) {
	_, receivesApplicationFilter := h.packetProcessor.(forwarding.ApplicationFilterReceiver)
	provider, providesFilterTypes := h.packetProcessor.(forwarding.CaptureFilterTypeProvider)
	applicationMatcher := h.applicationFilter != nil && (h.packetProcessor == nil || receivesApplicationFilter || providesFilterTypes)
	radiusIngress := !h.config.VoIPMode && h.applicationFilter != nil && h.packetProcessor == nil
	catalog := sharedfilter.CaptureFilterCatalog(h.config.SupportedFilterTypes, h.config.VoIPMode, radiusIngress, applicationMatcher)
	if providesFilterTypes {
		// A concrete selector may implement completed-message matching without
		// receiving packet-local ApplicationFilter callbacks. Its claims only narrow
		// the requested/default catalog; they never create custom RADIUS ingress.
		names := provider.SupportedCaptureFilterTypes()
		if names == nil {
			names = []string{}
		}
		concrete := sharedfilter.CaptureFilterCatalog(names, h.config.VoIPMode, false, true)
		supported := make(map[string]bool, len(concrete))
		for _, name := range concrete {
			supported[name] = true
		}
		intersection := make([]string, 0, len(catalog))
		for _, name := range catalog {
			if supported[name] {
				intersection = append(intersection, name)
			}
		}
		catalog = intersection
	}
	if err := h.filterManager.SetSupportedFilterTypes(catalog); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	h.config.SupportedFilterTypes = catalog
	return radiusIngress, nil
}
