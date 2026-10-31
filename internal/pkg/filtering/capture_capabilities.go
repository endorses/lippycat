package filtering

import "github.com/endorses/lippycat/api/gen/management"

// CaptureFilterCatalog returns detached capabilities for the concrete capture
// path. Requested protocol families are intersected with implemented matchers;
// RADIUS additionally requires its observation-aware ingress path. A nil request
// selects compatibility profile defaults; an explicit empty request does not
// restore defaults. Eligible RADIUS ingress adds its concrete selector families.
func CaptureFilterCatalog(requested []string, voipMode, radiusIngress, applicationMatcher bool) []string {
	return CaptureFilterCatalogWithHTTP(requested, voipMode, radiusIngress, applicationMatcher, false)
}

// CaptureFilterCatalogWithHTTP preserves completed HTTP capabilities only when
// the caller has installed that concrete selector. Generic matchers remain
// unable to claim HTTP fields; this opt-in survives registration and reconnect.
func CaptureFilterCatalogWithHTTP(requested []string, voipMode, radiusIngress, applicationMatcher, httpEnabled bool) []string {
	if requested == nil {
		requested = []string{"bpf", "ip_address"}
		if voipMode {
			requested = append(requested, "sip_user", "phone_number", "sip_uri")
		}
	}
	if len(requested) == 0 {
		return []string{}
	}
	result := make([]string, 0, len(requested)+4)
	seen := make(map[string]bool, len(requested)+4)
	add := func(kind management.FilterType) {
		httpSupported := httpEnabled && (kind == management.FilterType_FILTER_HTTP_HOST || kind == management.FilterType_FILTER_HTTP_URL)
		if (!SupportsCaptureFilterType(kind) && !httpSupported) || (IsRADIUSFilter(kind) && !radiusIngress) || (kind != management.FilterType_FILTER_BPF && !applicationMatcher) {
			return
		}
		name := FilterTypeToString(kind)
		if !seen[name] {
			result = append(result, name)
			seen[name] = true
		}
	}
	for _, name := range requested {
		if name == "http_path" {
			name = "http_url"
		}
		if kind, err := ParseFilterType(name); err == nil {
			add(kind)
		}
	}
	if radiusIngress && applicationMatcher {
		for _, kind := range []management.FilterType{management.FilterType_FILTER_RADIUS_USERNAME, management.FilterType_FILTER_RADIUS_MAC, management.FilterType_FILTER_RADIUS_ATTRIBUTE, management.FilterType_FILTER_RADIUS_COMPOUND} {
			add(kind)
		}
	}
	return result
}
