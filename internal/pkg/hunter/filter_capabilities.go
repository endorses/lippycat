//go:build hunter || all

package hunter

import (
	"fmt"

	httpcapture "github.com/endorses/lippycat/internal/pkg/http"

	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
)

// HTTP is admitted only by the concrete retained raw-packet implementation.
// Provider strings alone cannot grant completed-message matching capability.
func (h *Hunter) hasConcreteHTTPSelection() bool {
	processor, ok := h.packetProcessor.(*httpcapture.HTTPPacketProcessor)
	return ok && processor != nil && h.config.ForwardMode != "events"
}

func (h *Hunter) closeOwnedHTTPProcessor() {
	if h.ownedHTTPProcessor != nil {
		h.ownedHTTPProcessor.Close()
	}
}

func concreteCaptureFilterCatalog(requested []string, voip, radius, matcher, http bool) []string {
	if !http {
		return sharedfilter.CaptureFilterCatalog(requested, voip, radius, matcher)
	}
	if requested == nil {
		requested = []string{"bpf", "ip_address"}
	}
	result := []string{}
	seen := map[string]bool{}
	for _, name := range requested {
		if name == "http_path" {
			name = "http_url"
		}
		if kind, err := sharedfilter.ParseFilterType(name); err == nil {
			name = sharedfilter.FilterTypeToString(kind)
		}
		if !seen[name] && matcher && (name == "http_host" || name == "http_url") {
			result = append(result, name)
			seen[name] = true
			continue
		}
		for _, supported := range sharedfilter.CaptureFilterCatalog([]string{name}, voip, radius, matcher) {
			if !seen[supported] {
				result = append(result, supported)
				seen[supported] = true
			}
		}
	}
	return result
}

// finalizeFilterCapabilities reconciles the concrete packet path before capture
// opens or registration advertises selectors. An incompatible cached candidate
// fails startup without silently removing its desired selectors.
func (h *Hunter) finalizeFilterCapabilities() (bool, error) {
	_, receivesApplicationFilter := h.packetProcessor.(forwarding.ApplicationFilterReceiver)
	provider, providesFilterTypes := h.packetProcessor.(forwarding.CaptureFilterTypeProvider)
	applicationMatcher := h.applicationFilter != nil && (h.packetProcessor == nil || receivesApplicationFilter || providesFilterTypes)
	radiusIngress := !h.config.VoIPMode && h.applicationFilter != nil && h.packetProcessor == nil
	httpEnabled := h.hasConcreteHTTPSelection()
	requested := h.config.SupportedFilterTypes
	if httpEnabled {
		requested = h.requestedFilterTypes
	}
	catalog := concreteCaptureFilterCatalog(requested, h.config.VoIPMode, radiusIngress, applicationMatcher, httpEnabled)
	if providesFilterTypes {
		// A concrete selector may implement completed-message matching without
		// receiving packet-local ApplicationFilter callbacks. Its claims only narrow
		// the requested/default catalog; they never create custom RADIUS ingress.
		names := provider.SupportedCaptureFilterTypes()
		if names == nil {
			names = []string{}
		}
		concrete := concreteCaptureFilterCatalog(names, h.config.VoIPMode, false, true, httpEnabled)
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
	if h.applicationFilter != nil {
		if err := h.applicationFilter.SetHTTPSelectionEnabled(httpEnabled); err != nil {
			return false, err
		}
	}
	if err := h.filterManager.SetHTTPSelectionEnabled(httpEnabled); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	if err := h.filterManager.SetSupportedFilterTypes(catalog); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	h.config.SupportedFilterTypes = catalog
	return radiusIngress, nil
}
