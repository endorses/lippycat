//go:build hunter || all

package hunter

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

var errMailSelectionLimit = errors.New("mail selection exceeds supplied metadata limit")
var errMailSelectionScope = errors.New("mail selection belongs to another matcher or input")

type mailSelectionIdentity struct {
	id       string
	lifetime [32]byte
}
type mailSelectionCandidate struct {
	mailSelectionIdentity
	kind    management.FilterType
	pattern string
}
type mailSelectionSnapshot struct {
	owner              *ApplicationFilter
	candidates         []mailSelectionCandidate
	direct             []mailSelectionIdentity
	unfiltered         bool
	unfilteredLifetime [32]byte
	bytes              int
}

const mailSelectionBaseBytes = int(unsafe.Sizeof(mailSelectionSnapshot{}))
const mailSelectionCandidateBytes = int(unsafe.Sizeof(mailSelectionCandidate{}))
const mailSelectionIdentityBytes = int(unsafe.Sizeof(mailSelectionIdentity{}))

func (s *mailSelectionSnapshot) Bytes() int {
	if s == nil {
		return 0
	}
	return s.bytes
}

// Charge fixed descriptors and exact owned text before allocating or copying.
// There is no auxiliary policy-sized map or match-ID list on the capture path.
func chargeMailSelection(total *int, limit int, amounts ...int) bool {
	for _, amount := range amounts {
		if amount < 0 || *total > limit || amount > limit-*total {
			return false
		}
		*total += amount
	}
	return true
}

func (h *Hunter) SnapshotMailSelection(info capture.PacketInfo, limit int) (email.MailSelectionSnapshot, error) {
	af := h.applicationFilter
	if af == nil || info.Packet == nil {
		return nil, errMailSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	var source, destination netip.Addr
	if network := info.Packet.NetworkLayer(); network != nil {
		source, _ = netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
		destination, _ = netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
		source, destination = source.Unmap(), destination.Unmap()
	}
	matchesIP := func(rule mailSelectionRule) bool {
		return rule.address.IsValid() && (rule.address == source || rule.address == destination) ||
			rule.prefix.IsValid() && (rule.prefix.Contains(source) || rule.prefix.Contains(destination))
	}
	total, candidateCount, directCount := 0, 0, 0
	if !chargeMailSelection(&total, limit, mailSelectionBaseBytes) {
		return nil, errMailSelectionLimit
	}
	for _, rule := range af.mailSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if matchesIP(rule) {
				if !chargeMailSelection(&total, limit, mailSelectionIdentityBytes, len(rule.id)) {
					return nil, errMailSelectionLimit
				}
				directCount++
			}
		} else {
			if !chargeMailSelection(&total, limit, mailSelectionCandidateBytes, len(rule.id), len(rule.pattern)) {
				return nil, errMailSelectionLimit
			}
			candidateCount++
		}
	}
	s := &mailSelectionSnapshot{owner: af, bytes: total, candidates: make([]mailSelectionCandidate, 0, candidateCount), direct: make([]mailSelectionIdentity, 0, directCount)}
	if len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow {
		s.unfiltered, s.unfilteredLifetime = true, af.unfilteredSelectionFingerprint
	}
	for _, rule := range af.mailSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if matchesIP(rule) {
				s.direct = append(s.direct, mailSelectionIdentity{id: strings.Clone(rule.id), lifetime: rule.lifetime})
			}
		} else {
			s.candidates = append(s.candidates, mailSelectionCandidate{mailSelectionIdentity: mailSelectionIdentity{id: strings.Clone(rule.id), lifetime: rule.lifetime}, kind: rule.kind, pattern: strings.Clone(rule.pattern)})
		}
	}
	sort.Slice(s.candidates, func(i, j int) bool { return s.candidates[i].id < s.candidates[j].id })
	sort.Slice(s.direct, func(i, j int) bool { return s.direct[i].id < s.direct[j].id })
	return s, nil
}

func sameMailCandidate(a, b mailSelectionCandidate) bool {
	return a.id == b.id && a.lifetime == b.lifetime && a.kind == b.kind && a.pattern == b.pattern
}

// Intersect retains only common message predicates. Direct IP evidence belongs
// to its original packet and is deliberately never inherited by another packet.
func (s *mailSelectionSnapshot) Intersect(other email.MailSelectionSnapshot, limit int) (email.MailSelectionSnapshot, error) {
	next, ok := other.(*mailSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner {
		return nil, errMailSelectionScope
	}
	total, count := 0, 0
	if !chargeMailSelection(&total, limit, mailSelectionBaseBytes) {
		return nil, errMailSelectionLimit
	}
	visit := func(apply func(mailSelectionCandidate) bool) bool {
		for i, j := 0, 0; i < len(s.candidates) && j < len(next.candidates); {
			a, b := s.candidates[i], next.candidates[j]
			if a.id < b.id {
				i++
				continue
			}
			if b.id < a.id {
				j++
				continue
			}
			if sameMailCandidate(a, b) && !apply(a) {
				return false
			}
			i++
			j++
		}
		return true
	}
	if !visit(func(c mailSelectionCandidate) bool {
		count++
		return chargeMailSelection(&total, limit, mailSelectionCandidateBytes, len(c.id), len(c.pattern))
	}) {
		return nil, errMailSelectionLimit
	}
	result := &mailSelectionSnapshot{owner: s.owner, bytes: total, candidates: make([]mailSelectionCandidate, 0, count), unfiltered: s.unfiltered && next.unfiltered && s.unfilteredLifetime == next.unfilteredLifetime, unfilteredLifetime: s.unfilteredLifetime}
	visit(func(c mailSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		result.candidates = append(result.candidates, c)
		return true
	})
	return result, nil
}

func mailCandidateMatches(c mailSelectionCandidate, m *types.EmailMetadata) bool {
	if c.kind == management.FilterType_FILTER_EMAIL_SUBJECT {
		return m.Subject != "" && filtering.MatchGlob(c.pattern, m.Subject)
	}
	if m.MailFrom != "" && filtering.MatchGlob(c.pattern, m.MailFrom) {
		return true
	}
	for _, recipient := range m.RcptTo {
		if recipient != "" && filtering.MatchGlob(c.pattern, recipient) {
			return true
		}
	}
	return false
}

func (h *Hunter) SelectMailContribution(snapshot, common email.MailSelectionSnapshot, completed *types.EmailMetadata) (email.MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailSelectionSnapshot)
	shared, valid := common.(*mailSelectionSnapshot)
	if !ok || !valid || packet == nil || shared == nil || completed == nil || packet.owner != shared.owner || packet.owner != h.applicationFilter {
		return email.MailSelectedContribution{}, errMailSelectionScope
	}
	af := packet.owner
	af.mu.RLock()
	proof, direct := make(capturepolicy.FilterSelectionProof), make(capturepolicy.FilterSelectionProof)
	for _, c := range shared.candidates {
		at := sort.Search(len(packet.candidates), func(i int) bool { return packet.candidates[i].id >= c.id })
		current, exists := af.selectionFingerprints[c.id]
		if at < len(packet.candidates) && sameMailCandidate(packet.candidates[at], c) && exists && current == c.lifetime && mailCandidateMatches(c, completed) {
			proof[c.id] = c.lifetime
		}
	}
	for _, candidate := range packet.direct {
		if current, exists := af.selectionFingerprints[candidate.id]; exists && current == candidate.lifetime {
			direct[candidate.id] = candidate.lifetime
		}
	}
	if packet.unfiltered && shared.unfiltered && packet.unfilteredLifetime == shared.unfilteredLifetime && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow && af.unfilteredSelectionFingerprint == shared.unfilteredLifetime {
		proof[unfilteredSelection] = shared.unfilteredLifetime
	}
	af.mu.RUnlock()
	if len(proof) == 0 && len(direct) == 0 {
		return email.MailSelectedContribution{}, nil
	}
	selection := mailPacketSelection{direct: direct, owners: []capturepolicy.FilterSelectionProof{proof}}
	return email.MailSelectedContribution{Forward: func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool) error {
		return h.forwardSelectedEmailPacket(info, metadata, selection, localGuard)
	}}, nil
}

var _ email.MailSelectionProvider = (*Hunter)(nil)

func (h *Hunter) SelectMailOriginal(snapshot email.MailSelectionSnapshot) (email.MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != h.applicationFilter {
		return email.MailSelectedContribution{}, errMailSelectionScope
	}
	af := packet.owner
	af.mu.RLock()
	selection := mailPacketSelection{direct: make(capturepolicy.FilterSelectionProof)}
	for _, candidate := range packet.direct {
		if current, exists := af.selectionFingerprints[candidate.id]; exists && current == candidate.lifetime {
			selection.direct[candidate.id] = candidate.lifetime
		}
	}
	if packet.unfiltered && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow && af.unfilteredSelectionFingerprint == packet.unfilteredLifetime {
		selection.unfiltered = packet.unfilteredLifetime
	}
	af.mu.RUnlock()
	if len(selection.direct) == 0 && selection.unfiltered == ([32]byte{}) {
		return email.MailSelectedContribution{}, nil
	}
	return email.MailSelectedContribution{Forward: func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool) error {
		return h.forwardSelectedEmailPacket(info, metadata, selection, localGuard)
	}}, nil
}

var _ email.MailOriginalSelectionProvider = (*Hunter)(nil)
