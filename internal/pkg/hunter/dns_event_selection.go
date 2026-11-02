//go:build hunter || all

package hunter

import (
	"slices"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

// dnsEventSelector runs only after canonical wire completion. Physical epoch
// fencing and serialized policy publication are owned by the event ingress path.
type dnsEventSelector struct{ hunter *Hunter }

func (s dnsEventSelector) MatchDNSMessage(input eventanalysis.DNSMessageSelectionInput) bool {
	h := s.hunter
	if h == nil || h.config.DNSEvents == nil || h.config.ForwardMode != "events" || h.filterManager == nil || h.applicationFilter == nil || input.Metadata == nil || !h.filterManager.CaptureAllowed(time.Now()) {
		return false
	}
	cfg := h.config.DNSEvents
	if !slices.Contains(cfg.Ports, input.SourcePort) && !slices.Contains(cfg.Ports, input.DestinationPort) {
		return false
	}
	udp, tcp := strings.EqualFold(input.Transport, "udp"), strings.EqualFold(input.Transport, "tcp")
	if !udp && !tcp || cfg.UDPOnly && !udp {
		return false
	}
	af := h.applicationFilter
	af.mu.RLock()
	defer af.mu.RUnlock()
	if len(af.selectionFingerprints) == 0 {
		return af.noFilterPolicy == NoFilterPolicyAllow
	}
	if input.Source.IsValid() {
		if _, matched := af.matchSingleIP(input.Source.Unmap()); matched {
			return true
		}
	}
	if input.Destination.IsValid() {
		if _, matched := af.matchSingleIP(input.Destination.Unmap()); matched {
			return true
		}
	}
	if af.dnsMatcher != nil {
		for _, domain := range input.Domains {
			if domain != "" {
				if matched, _ := af.dnsMatcher.MatchDomain(domain); matched {
					return true
				}
			}
		}
	}
	return false
}

var _ eventanalysis.DNSMessageSelector = dnsEventSelector{}
