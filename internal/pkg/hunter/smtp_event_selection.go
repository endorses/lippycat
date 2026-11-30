//go:build hunter || all

package hunter

import (
	"net/netip"
	"slices"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
)

type smtpEventSelector struct {
	hunter *Hunter
	local  *email.ContentFilter
}

func newSMTPEventSelector(h *Hunter) *smtpEventSelector {
	return &smtpEventSelector{hunter: h, local: email.NewContentFilter(h.config.SMTPEvents.Content)}
}

// The event runtime supplies captured completion proof and the scoped TCP tuple.
// Policy publication joins the previous runtime before changing its matcher.
func (s *smtpEventSelector) MatchSMTPMessage(metadata *types.EmailMetadata, flow events.FlowTuple) bool {
	h := s.hunter
	if h.config.ForwardMode != "events" || h.config.SMTPEvents == nil || metadata == nil || metadata.Protocol != "SMTP" || flow.Protocol != 6 {
		return false
	}
	ports := h.config.SMTPEvents.Ports
	if !slices.Contains(ports, flow.SourcePort) && !slices.Contains(ports, flow.DestinationPort) {
		return false
	}
	if h.filterManager == nil || h.applicationFilter == nil || !h.filterManager.CaptureAllowed(time.Now()) || !s.local.Match(metadata) {
		return false
	}
	af := h.applicationFilter
	af.mu.RLock()
	defer af.mu.RUnlock()
	if !af.hasSelectingPolicyLocked() {
		return af.allowsUnfilteredLocked()
	}
	for _, endpoint := range []netip.Addr{flow.SourceAddress, flow.DestinationAddress} {
		if endpoint.IsValid() {
			if _, matched := af.matchSingleIP(endpoint.Unmap()); matched {
				return true
			}
		}
	}
	for _, rule := range af.mailSelectionRules {
		if rule.kind != management.FilterType_FILTER_IP_ADDRESS && mailCandidateMatches(mailSelectionCandidate{kind: rule.kind, pattern: rule.pattern}, metadata) {
			return true
		}
	}
	return false
}
