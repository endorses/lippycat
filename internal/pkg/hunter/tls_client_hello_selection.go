//go:build hunter || tap || all

package hunter

import tlscapture "github.com/endorses/lippycat/internal/pkg/tls"

// SetTLSClientHelloPublisher installs the synchronous sink before capture starts.
func (p *TLSPacketSelectionProvider) SetTLSClientHelloPublisher(publish func(tlscapture.ClientHelloCompletion)) {
	p.publishHello = publish
}

func (p *TLSPacketSelectionProvider) ObservesTLSClientHellos() bool {
	return p.publishHello != nil && p.local.SelectsOnlySNI()
}

func (p *TLSPacketSelectionProvider) ObserveTLSClientHello(proof tlscapture.PacketMessageProof, completion tlscapture.ClientHelloCompletion) {
	selected, ok := proof.(*tlsMessageProof)
	if !ok || selected == nil || selected.owner != p.filter || selected.local != p.local || !selected.localMatched || !p.ObservesTLSClientHellos() {
		return
	}
	af := p.filter
	af.mu.RLock()
	defer af.mu.RUnlock()
	for id, lifetime := range selected.tokens {
		current := af.selectionFingerprints[id] == lifetime
		if id == unfilteredSelection {
			current = af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == lifetime
		}
		if current && lifetime != ([32]byte{}) {
			p.publishHello(completion)
			return
		}
	}
}

func (s *tlsSelectionSnapshot) visitCommonIPs(other *tlsSelectionSnapshot, visit func(tlsSelectionIdentity) bool) bool {
	if !s.hello || !other.hello {
		return true
	}
	for i, j := 0, 0; i < len(s.direct) && j < len(other.direct); {
		a, b := s.direct[i], other.direct[j]
		switch {
		case a.id < b.id:
			i++
		case b.id < a.id:
			j++
		default:
			if a == b && !visit(a) {
				return false
			}
			i++
			j++
		}
	}
	return true
}
