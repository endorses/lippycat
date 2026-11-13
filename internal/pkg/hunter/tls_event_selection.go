//go:build hunter || all

package hunter

import (
	"slices"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

// tlsEventSelector evaluates canonical completed hellos under the strict event
// capture/publication boundary. A physical epoch never supplies policy authority.
type tlsEventSelector struct{ hunter *Hunter }

func (s tlsEventSelector) MatchTLSMessage(input eventanalysis.TLSMessageSelectionInput) bool {
	h := s.hunter
	if h == nil || h.config.TLSEvents == nil || h.config.ForwardMode != "events" || h.filterManager == nil || h.applicationFilter == nil || input.Metadata == nil || !h.filterManager.CaptureAllowed(time.Now()) {
		return false
	}
	if !slices.Contains(h.config.TLSEvents.Ports, input.SourcePort) && !slices.Contains(h.config.TLSEvents.Ports, input.DestinationPort) {
		return false
	}
	metadata := input.Metadata
	if metadata.HandshakeType != "ClientHello" && metadata.HandshakeType != "ServerHello" && metadata.HandshakeType != "HelloRetryRequest" {
		return false
	}
	af := h.applicationFilter
	af.mu.RLock()
	defer af.mu.RUnlock()
	if !af.hasSelectingPolicyLocked() {
		return af.allowsUnfilteredLocked()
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
	if af.tlsMatcher == nil {
		return false
	}
	matched, _ := af.tlsMatcher.MatchTLSHandshake(metadata.Sni, metadata.Ja3, metadata.Ja3S, metadata.Ja4)
	return matched
}

var _ eventanalysis.TLSMessageSelector = tlsEventSelector{}
