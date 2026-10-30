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
	applicationMatcher := h.applicationFilter != nil && (h.packetProcessor == nil || receivesApplicationFilter)
	radiusIngress := !h.config.VoIPMode && h.applicationFilter != nil && h.packetProcessor == nil
	catalog := sharedfilter.CaptureFilterCatalog(h.config.SupportedFilterTypes, h.config.VoIPMode, radiusIngress, applicationMatcher)
	if err := h.filterManager.SetSupportedFilterTypes(catalog); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	h.config.SupportedFilterTypes = catalog
	return radiusIngress, nil
}
