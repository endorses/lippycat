//go:build hunter || tap || all

package hunter

import (
	"context"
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
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// MailPacketPublisher admits an original and reevaluates its guard at admission
// and final sealing. It invokes release exactly once on acceptance or refusal.
type MailPacketPublisher func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error

// MailPacketSelectionProvider retains captured predicate lifetimes for native
// completed-message selection. The native processor owns local content filters.
type MailPacketSelectionProvider struct {
	filter          *ApplicationFilter
	publish         MailPacketPublisher
	publishDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error
	report          func(string, uint64)
	publishSMTP     func(email.SMTPCompletion)
}

// NewMailPacketSelectionProvider borrows the matcher and publisher for one run.
// Join native workers and pending publications before closing either owner.
func NewMailPacketSelectionProvider(af *ApplicationFilter, publish MailPacketPublisher, report func(string, uint64)) *MailPacketSelectionProvider {
	return &MailPacketSelectionProvider{filter: af, publish: publish, report: report}
}

func (p *MailPacketSelectionProvider) RecordEmailLoss(reason string, originals uint64) {
	if p.report != nil {
		p.report(reason, originals)
	}
}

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
	commonIP           bool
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

// MailSnapshotSelectionBudget computes the owned snapshot representation without
// allocation. SnapshotMailSelection checks the same bound again under the policy
// lock; a policy change cannot allocate beyond the reservation it was offered.
func (p *MailPacketSelectionProvider) MailSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return 0, errMailSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	total, _, _, err := af.mailSnapshotSelectionBudgetLocked(info, limit)
	return total, err
}

func mailPacketAddresses(info capture.PacketInfo) (source, destination netip.Addr) {
	if network := info.Packet.NetworkLayer(); network != nil {
		source, _ = netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
		destination, _ = netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
		source, destination = source.Unmap(), destination.Unmap()
	}
	return source, destination
}

func mailRuleMatchesIP(rule mailSelectionRule, source, destination netip.Addr) bool {
	return rule.address.IsValid() && (rule.address == source || rule.address == destination) ||
		rule.prefix.IsValid() && (rule.prefix.Contains(source) || rule.prefix.Contains(destination))
}

// The caller holds af.mu for reading throughout sizing or construction.
func (af *ApplicationFilter) mailSnapshotSelectionBudgetLocked(info capture.PacketInfo, limit int) (total, candidateCount, directCount int, err error) {
	source, destination := mailPacketAddresses(info)
	if !chargeMailSelection(&total, limit, mailSelectionBaseBytes) {
		return 0, 0, 0, errMailSelectionLimit
	}
	for _, rule := range af.mailSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if mailRuleMatchesIP(rule, source, destination) {
				if !chargeMailSelection(&total, limit, mailSelectionIdentityBytes, len(rule.id)) {
					return 0, 0, 0, errMailSelectionLimit
				}
				directCount++
			}
		} else {
			if !chargeMailSelection(&total, limit, mailSelectionCandidateBytes, len(rule.id), len(rule.pattern)) {
				return 0, 0, 0, errMailSelectionLimit
			}
			candidateCount++
		}
	}
	return total, candidateCount, directCount, nil
}

func (p *MailPacketSelectionProvider) SnapshotMailSelection(info capture.PacketInfo, limit int) (email.MailSelectionSnapshot, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return nil, errMailSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	total, candidateCount, directCount, err := af.mailSnapshotSelectionBudgetLocked(info, limit)
	if err != nil {
		return nil, err
	}
	source, destination := mailPacketAddresses(info)
	s := &mailSelectionSnapshot{owner: af, bytes: total, candidates: make([]mailSelectionCandidate, 0, candidateCount), direct: make([]mailSelectionIdentity, 0, directCount), commonIP: p.ObservesSMTPCompletions()}
	if af.allowsUnfilteredLocked() {
		s.unfiltered, s.unfilteredLifetime = true, af.unfilteredSelectionFingerprint
	}
	for _, rule := range af.mailSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if mailRuleMatchesIP(rule, source, destination) {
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

// Intersect retains common message predicates. A native SMTP completion can
// additionally use IP rules present on every contributor. The raw forwarding
// path always uses its original's direct IP proof and ignores common IP rules.
func (s *mailSelectionSnapshot) Intersect(other email.MailSelectionSnapshot, limit int) (email.MailSelectionSnapshot, error) {
	next, ok := other.(*mailSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner {
		return nil, errMailSelectionScope
	}
	total, count, ipCount := 0, 0, 0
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
	if !s.visitCommonIPs(next, func(c mailSelectionIdentity) bool {
		ipCount++
		return chargeMailSelection(&total, limit, mailSelectionIdentityBytes, len(c.id))
	}) {
		return nil, errMailSelectionLimit
	}
	result := &mailSelectionSnapshot{owner: s.owner, bytes: total, candidates: make([]mailSelectionCandidate, 0, count), direct: make([]mailSelectionIdentity, 0, ipCount), commonIP: s.commonIP && next.commonIP, unfiltered: s.unfiltered && next.unfiltered && s.unfilteredLifetime == next.unfilteredLifetime, unfilteredLifetime: s.unfilteredLifetime}
	visit(func(c mailSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		result.candidates = append(result.candidates, c)
		return true
	})
	s.visitCommonIPs(next, func(c mailSelectionIdentity) bool {
		c.id = strings.Clone(c.id)
		result.direct = append(result.direct, c)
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

func (p *MailPacketSelectionProvider) SelectMailContribution(snapshot, common email.MailSelectionSnapshot, completed *types.EmailMetadata) (email.MailSelectedContribution, error) {
	return p.SelectMailOriginalOwners(snapshot, []email.MailOwnerSelection{{Common: common, Metadata: completed}}, int(^uint(0)>>1))
}

var _ email.MailSelectionProvider = (*MailPacketSelectionProvider)(nil)

func (p *MailPacketSelectionProvider) SelectMailOriginal(snapshot email.MailSelectionSnapshot) (email.MailSelectedContribution, error) {
	return p.SelectMailOriginalOwners(snapshot, nil, int(^uint(0)>>1))
}

var _ email.MailOriginalSelectionProvider = (*MailPacketSelectionProvider)(nil)

// The charge describes owned logical evidence: map headers, entries and their
// owned ID text, the owner slice and forwarding closure. Go allocator overhead
// is deliberately not represented as physical-memory accounting.
const mailProofMapBytes = int(unsafe.Sizeof(capturepolicy.FilterSelectionProof{}))
const mailProofEntryBytes = int(unsafe.Sizeof(mailSelectionIdentity{}))

// Hunter compatibility wrappers may create a provider and publisher capture for
// this retained proof. Charge those fixed descriptors conservatively even when
// tap supplies a run-owned provider; never retain them outside the proof budget.
const mailGroupedSelectionBytes = int(unsafe.Sizeof(MailPacketSelectionProvider{})) + int(unsafe.Sizeof((*ApplicationFilter)(nil))) + int(unsafe.Sizeof(mailPacketSelection{})) + int(unsafe.Sizeof((*MailPacketSelectionProvider)(nil))) + int(unsafe.Sizeof(email.MailSelectedContribution{})) + int(unsafe.Sizeof((func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error)(nil))) + int(unsafe.Sizeof((func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error)(nil)))

// mailGroupedBaseBudget charges the shared retained representation and both
// the map-valued owner slice elements and their logical map headers.
func mailGroupedBaseBudget(ownerCount, limit int) (int, error) {
	total := 0
	if ownerCount < 0 || !chargeMailSelection(&total, limit, mailGroupedSelectionBytes, mailProofMapBytes) || ownerCount > (limit-total)/mailProofMapBytes {
		return 0, errMailSelectionLimit
	}
	if !chargeMailSelection(&total, limit, ownerCount*mailProofMapBytes) || ownerCount > (limit-total)/mailProofMapBytes || !chargeMailSelection(&total, limit, ownerCount*mailProofMapBytes) {
		return 0, errMailSelectionLimit
	}
	return total, nil
}

// MailOriginalOwnersBudget uses a static captured-candidate upper bound rather
// than mutable match results. Every inherited proof is a subset of this packet's
// candidates, irrespective of the common owner snapshots or subsequent policy
// withdrawals. No metadata adapter, map, slice or closure is allocated here.
func (p *MailPacketSelectionProvider) MailOriginalOwnersBudget(snapshot email.MailSelectionSnapshot, ownerCount int) (int, error) {
	packet, ok := snapshot.(*mailSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != p.filter {
		return 0, errMailSelectionScope
	}
	af := packet.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	limit := int(^uint(0) >> 1)
	total, err := mailGroupedBaseBudget(ownerCount, limit)
	if err != nil {
		return 0, err
	}
	for _, candidate := range packet.direct {
		if !chargeMailSelection(&total, limit, mailProofEntryBytes, len(candidate.id)) {
			return 0, errMailSelectionLimit
		}
	}
	perOwner := 0
	for _, candidate := range packet.candidates {
		if !chargeMailSelection(&perOwner, limit, mailProofEntryBytes, len(candidate.id)) {
			return 0, errMailSelectionLimit
		}
	}
	if packet.unfiltered && !chargeMailSelection(&perOwner, limit, mailProofEntryBytes, len(unfilteredSelection)) {
		return 0, errMailSelectionLimit
	}
	if perOwner != 0 && ownerCount > (limit-total)/perOwner {
		return 0, errMailSelectionLimit
	}
	if !chargeMailSelection(&total, limit, ownerCount*perOwner) {
		return 0, errMailSelectionLimit
	}
	return total, nil
}

var _ email.MailGroupedSelectionBudgetProvider = (*MailPacketSelectionProvider)(nil)

func (p *MailPacketSelectionProvider) SelectMailOriginalOwners(snapshot email.MailSelectionSnapshot, owners []email.MailOwnerSelection, limit int) (email.MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != p.filter {
		return email.MailSelectedContribution{}, errMailSelectionScope
	}
	for _, owner := range owners {
		shared, valid := owner.Common.(*mailSelectionSnapshot)
		if !valid || shared == nil || shared.owner != packet.owner || owner.Metadata == nil {
			return email.MailSelectedContribution{}, errMailSelectionScope
		}
	}
	af := packet.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	current := func(candidate mailSelectionIdentity) bool {
		fingerprint, exists := af.selectionFingerprints[candidate.id]
		return exists && fingerprint == candidate.lifetime
	}
	matching := func(shared *mailSelectionSnapshot, metadata *types.EmailMetadata, visit func(string, [32]byte) bool) bool {
		for _, candidate := range shared.candidates {
			at := sort.Search(len(packet.candidates), func(i int) bool { return packet.candidates[i].id >= candidate.id })
			if at < len(packet.candidates) && sameMailCandidate(packet.candidates[at], candidate) && current(candidate.mailSelectionIdentity) && mailCandidateMatches(candidate, metadata) {
				if !visit(candidate.id, candidate.lifetime) {
					return false
				}
			}
		}
		if packet.unfiltered && shared.unfiltered && packet.unfilteredLifetime == shared.unfilteredLifetime && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == shared.unfilteredLifetime {
			return visit(unfilteredSelection, shared.unfilteredLifetime)
		}
		return true
	}
	total, err := mailGroupedBaseBudget(len(owners), limit)
	if err != nil {
		return email.MailSelectedContribution{}, err
	}
	directCount := 0
	for _, candidate := range packet.direct {
		if current(candidate) {
			if !chargeMailSelection(&total, limit, mailProofEntryBytes, len(candidate.id)) {
				return email.MailSelectedContribution{}, errMailSelectionLimit
			}
			directCount++
		}
	}
	allOwners := len(owners) != 0
	for _, owner := range owners {
		count := 0
		if !matching(owner.Common.(*mailSelectionSnapshot), owner.Metadata, func(id string, _ [32]byte) bool {
			count++
			return chargeMailSelection(&total, limit, mailProofEntryBytes, len(id))
		}) {
			return email.MailSelectedContribution{}, errMailSelectionLimit
		}
		allOwners = allOwners && count != 0
	}
	unfiltered := packet.unfiltered && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == packet.unfilteredLifetime
	if directCount == 0 && !unfiltered && !allOwners {
		return email.MailSelectedContribution{}, nil
	}
	selection := mailPacketSelection{direct: make(capturepolicy.FilterSelectionProof, directCount), owners: make([]capturepolicy.FilterSelectionProof, len(owners))}
	for _, candidate := range packet.direct {
		if current(candidate) {
			selection.direct[strings.Clone(candidate.id)] = candidate.lifetime
		}
	}
	if unfiltered {
		selection.unfiltered = packet.unfilteredLifetime
	}
	for index, owner := range owners {
		proof := make(capturepolicy.FilterSelectionProof)
		matching(owner.Common.(*mailSelectionSnapshot), owner.Metadata, func(id string, lifetime [32]byte) bool { proof[strings.Clone(id)] = lifetime; return true })
		selection.owners[index] = proof
	}
	retained := func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool, release func()) error {
		return p.forwardSelectedEmailPacket(info, metadata, selection, localGuard, release)
	}
	result := email.MailSelectedContribution{Bytes: total, ForwardRetained: retained, Forward: func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool) error {
		return retained(info, metadata, localGuard, nil)
	}}
	if p.publishDetached != nil {
		result.ForwardDetached = func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool, release func()) error {
			metadata = selectedMailMetadata(info, metadata, len(selection.owners), true)
			return p.publishDetached(ctx, info, metadata, p.mailSelectionCheck(selection, localGuard), release)
		}
	}
	return result, nil
}

var _ email.MailGroupedSelectionProvider = (*MailPacketSelectionProvider)(nil)

func (s *mailSelectionSnapshot) IndependentSnapshotSize() int {
	if s == nil {
		return -1
	}
	size := mailSelectionBaseBytes
	limit := int(^uint(0) >> 1)
	for _, direct := range s.direct {
		if !chargeMailSelection(&size, limit, mailSelectionIdentityBytes, len(direct.id)) {
			return -1
		}
	}
	return size
}
func (s *mailSelectionSnapshot) IndependentSnapshot(limit int) (email.MailSelectionSnapshot, error) {
	size := s.IndependentSnapshotSize()
	if size < 0 || size > limit {
		return nil, errMailSelectionLimit
	}
	result := &mailSelectionSnapshot{owner: s.owner, bytes: size, unfiltered: s.unfiltered, unfilteredLifetime: s.unfilteredLifetime, direct: make([]mailSelectionIdentity, len(s.direct))}
	for i, direct := range s.direct {
		result.direct[i] = mailSelectionIdentity{id: strings.Clone(direct.id), lifetime: direct.lifetime}
	}
	return result, nil
}
