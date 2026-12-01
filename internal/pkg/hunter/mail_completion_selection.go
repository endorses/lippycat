//go:build hunter || tap || all

package hunter

import "github.com/endorses/lippycat/internal/pkg/email"

// SetSMTPCompletionPublisher installs a synchronous sink before capture starts.
func (p *MailPacketSelectionProvider) SetSMTPCompletionPublisher(publish func(email.SMTPCompletion)) {
	p.publishSMTP = publish
}

func (p *MailPacketSelectionProvider) ObservesSMTPCompletions() bool { return p.publishSMTP != nil }

func (p *MailPacketSelectionProvider) ObserveSMTPCompletion(common email.MailSelectionSnapshot, completion email.SMTPCompletion) {
	snapshot, ok := common.(*mailSelectionSnapshot)
	if !ok || snapshot == nil || snapshot.owner != p.filter || p.filter == nil || p.publishSMTP == nil || completion.Metadata == nil {
		return
	}
	af := p.filter
	af.mu.RLock()
	defer af.mu.RUnlock()
	if snapshot.matchesSMTPCompletion(af, completion) {
		p.publishSMTP(completion)
	}
}

func (s *mailSelectionSnapshot) matchesSMTPCompletion(af *ApplicationFilter, completion email.SMTPCompletion) bool {
	if s.unfiltered && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == s.unfilteredLifetime {
		return true
	}
	for _, candidate := range s.candidates {
		if lifetime, ok := af.selectionFingerprints[candidate.id]; ok && lifetime == candidate.lifetime && mailCandidateMatches(candidate, completion.Metadata) {
			return true
		}
	}
	if s.commonIP {
		for _, candidate := range s.direct {
			if lifetime, ok := af.selectionFingerprints[candidate.id]; ok && lifetime == candidate.lifetime {
				return true
			}
		}
	}
	return false
}

func (s *mailSelectionSnapshot) visitCommonIPs(other *mailSelectionSnapshot, visit func(mailSelectionIdentity) bool) bool {
	if !s.commonIP || !other.commonIP {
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
