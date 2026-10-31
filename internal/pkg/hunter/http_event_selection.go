//go:build hunter || all

package hunter

import (
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
)

// httpEventSelector evaluates one completed HTTP message. The owning runtime's
// strict capture/producer boundary serializes policy publication; packet-local
// guesses never grant completed-message selection authority.
type httpEventSelector struct {
	hunter *Hunter
	local  *httpcapture.ContentFilter
}

func (s httpEventSelector) MatchHTTPMessage(input eventanalysis.HTTPMessageSelectionInput) bool {
	h := s.hunter
	if h == nil || h.filterManager == nil || h.applicationFilter == nil || input.Metadata == nil || !h.filterManager.CaptureAllowed(time.Now()) {
		return false
	}
	if s.local != nil && !s.local.Match(input.Metadata) {
		return false
	}
	af := h.applicationFilter
	af.mu.RLock()
	defer af.mu.RUnlock()
	if !af.httpSelectionEnabled {
		return false
	}
	if len(af.selectionFingerprints) == 0 {
		return af.noFilterPolicy == NoFilterPolicyAllow
	}
	source, destination := input.Source.Unmap(), input.Destination.Unmap()
	for _, rule := range af.httpSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if httpRuleMatchesIP(rule, source, destination) {
				return true
			}
		} else if httpCandidateMatches(httpSelectionCandidate{kind: rule.kind, pattern: rule.pattern}, input.Metadata) {
			return true
		}
	}
	return false
}

var _ eventanalysis.HTTPMessageSelector = httpEventSelector{}
