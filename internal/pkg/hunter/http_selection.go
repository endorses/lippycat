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
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

var errHTTPSelectionLimit = errors.New("http selection exceeds supplied metadata limit")
var errHTTPSelectionScope = errors.New("http selection belongs to another matcher or input")

type httpSelectionIdentity struct {
	id       string
	lifetime [32]byte
}
type httpSelectionCandidate struct {
	httpSelectionIdentity
	kind    management.FilterType
	pattern string
}
type httpSelectionSnapshot struct {
	owner              *ApplicationFilter
	candidates         []httpSelectionCandidate
	direct             []httpSelectionIdentity
	unfiltered         bool
	unfilteredLifetime [32]byte
	bytes              int
}

const httpSelectionBaseBytes = int(unsafe.Sizeof(httpSelectionSnapshot{}))
const httpSelectionCandidateBytes = int(unsafe.Sizeof(httpSelectionCandidate{}))
const httpSelectionIdentityBytes = int(unsafe.Sizeof(httpSelectionIdentity{}))

func (s *httpSelectionSnapshot) Bytes() int {
	if s == nil {
		return 0
	}
	return s.bytes
}

// Charge fixed descriptors and exact owned text before allocating or copying.
// There is no auxiliary policy-sized map or match-ID list on the capture path.
func chargeHTTPSelection(total *int, limit int, amounts ...int) bool {
	for _, amount := range amounts {
		if amount < 0 || *total > limit || amount > limit-*total {
			return false
		}
		*total += amount
	}
	return true
}

// HTTPSnapshotSelectionBudget computes the owned snapshot representation without
// allocation. SnapshotHTTPSelection checks the same bound again under the policy
// lock; a policy change cannot allocate beyond the reservation it was offered.
func (h *Hunter) HTTPSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	af := h.applicationFilter
	if af == nil || info.Packet == nil {
		return 0, errHTTPSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	total, _, _, err := af.httpSnapshotSelectionBudgetLocked(info, limit)
	return total, err
}

func httpPacketAddresses(info capture.PacketInfo) (source, destination netip.Addr) {
	if network := info.Packet.NetworkLayer(); network != nil {
		source, _ = netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
		destination, _ = netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
		source, destination = source.Unmap(), destination.Unmap()
	}
	return source, destination
}

func httpRuleMatchesIP(rule httpSelectionRule, source, destination netip.Addr) bool {
	return rule.address.IsValid() && (rule.address == source || rule.address == destination) ||
		rule.prefix.IsValid() && (rule.prefix.Contains(source) || rule.prefix.Contains(destination))
}

// The caller holds af.mu for reading throughout sizing or construction.
func (af *ApplicationFilter) httpSnapshotSelectionBudgetLocked(info capture.PacketInfo, limit int) (total, candidateCount, directCount int, err error) {
	source, destination := httpPacketAddresses(info)
	if !chargeHTTPSelection(&total, limit, httpSelectionBaseBytes) {
		return 0, 0, 0, errHTTPSelectionLimit
	}
	for _, rule := range af.httpSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if httpRuleMatchesIP(rule, source, destination) {
				if !chargeHTTPSelection(&total, limit, httpSelectionIdentityBytes, len(rule.id)) {
					return 0, 0, 0, errHTTPSelectionLimit
				}
				directCount++
			}
		} else {
			if !chargeHTTPSelection(&total, limit, httpSelectionCandidateBytes, len(rule.id), len(rule.pattern)) {
				return 0, 0, 0, errHTTPSelectionLimit
			}
			candidateCount++
		}
	}
	return total, candidateCount, directCount, nil
}

func (h *Hunter) SnapshotHTTPSelection(info capture.PacketInfo, limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	af := h.applicationFilter
	if af == nil || info.Packet == nil {
		return nil, errHTTPSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	total, candidateCount, directCount, err := af.httpSnapshotSelectionBudgetLocked(info, limit)
	if err != nil {
		return nil, err
	}
	source, destination := httpPacketAddresses(info)
	s := &httpSelectionSnapshot{owner: af, bytes: total, candidates: make([]httpSelectionCandidate, 0, candidateCount), direct: make([]httpSelectionIdentity, 0, directCount)}
	if len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow {
		s.unfiltered, s.unfilteredLifetime = true, af.unfilteredSelectionFingerprint
	}
	for _, rule := range af.httpSelectionRules {
		if rule.kind == management.FilterType_FILTER_IP_ADDRESS {
			if httpRuleMatchesIP(rule, source, destination) {
				s.direct = append(s.direct, httpSelectionIdentity{id: strings.Clone(rule.id), lifetime: rule.lifetime})
			}
		} else {
			s.candidates = append(s.candidates, httpSelectionCandidate{httpSelectionIdentity: httpSelectionIdentity{id: strings.Clone(rule.id), lifetime: rule.lifetime}, kind: rule.kind, pattern: strings.Clone(rule.pattern)})
		}
	}
	sort.Slice(s.candidates, func(i, j int) bool { return s.candidates[i].id < s.candidates[j].id })
	sort.Slice(s.direct, func(i, j int) bool { return s.direct[i].id < s.direct[j].id })
	return s, nil
}

func sameHTTPCandidate(a, b httpSelectionCandidate) bool {
	return a.id == b.id && a.lifetime == b.lifetime && a.kind == b.kind && a.pattern == b.pattern
}

// Intersect retains only common message predicates. Direct IP evidence belongs
// to its original packet and is deliberately never inherited by another packet.
func (s *httpSelectionSnapshot) Intersect(other httpcapture.HTTPSelectionSnapshot, limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	next, ok := other.(*httpSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner {
		return nil, errHTTPSelectionScope
	}
	total, count := 0, 0
	if !chargeHTTPSelection(&total, limit, httpSelectionBaseBytes) {
		return nil, errHTTPSelectionLimit
	}
	visit := func(apply func(httpSelectionCandidate) bool) bool {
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
			if sameHTTPCandidate(a, b) && !apply(a) {
				return false
			}
			i++
			j++
		}
		return true
	}
	if !visit(func(c httpSelectionCandidate) bool {
		count++
		return chargeHTTPSelection(&total, limit, httpSelectionCandidateBytes, len(c.id), len(c.pattern))
	}) {
		return nil, errHTTPSelectionLimit
	}
	result := &httpSelectionSnapshot{owner: s.owner, bytes: total, candidates: make([]httpSelectionCandidate, 0, count), unfiltered: s.unfiltered && next.unfiltered && s.unfilteredLifetime == next.unfilteredLifetime, unfilteredLifetime: s.unfilteredLifetime}
	visit(func(c httpSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		result.candidates = append(result.candidates, c)
		return true
	})
	return result, nil
}

func (h *Hunter) SelectHTTPContribution(snapshot, common httpcapture.HTTPSelectionSnapshot, completed *types.HTTPMetadata) (httpcapture.HTTPSelectedContribution, error) {
	return h.SelectHTTPOriginalOwners(snapshot, []httpcapture.HTTPOwnerSelection{{Common: common, Metadata: completed}}, int(^uint(0)>>1))
}

var _ httpcapture.HTTPSelectionProvider = (*Hunter)(nil)

func (h *Hunter) SelectHTTPOriginal(snapshot httpcapture.HTTPSelectionSnapshot) (httpcapture.HTTPSelectedContribution, error) {
	return h.SelectHTTPOriginalOwners(snapshot, nil, int(^uint(0)>>1))
}

var _ httpcapture.HTTPOriginalSelectionProvider = (*Hunter)(nil)

// The charge describes owned logical evidence: map headers, entries and their
// owned ID text, the owner slice and forwarding closure. Go allocator overhead
// is deliberately not represented as physical-memory accounting.
const httpProofMapBytes = int(unsafe.Sizeof(capturepolicy.FilterSelectionProof{}))
const httpProofEntryBytes = int(unsafe.Sizeof(httpSelectionIdentity{}))
const httpGroupedSelectionBytes = int(unsafe.Sizeof(httpPacketSelection{})) + int(unsafe.Sizeof((*Hunter)(nil))) + int(unsafe.Sizeof(httpcapture.HTTPSelectedContribution{})) + int(unsafe.Sizeof((func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error)(nil)))

// httpGroupedBaseBudget charges the shared retained representation and both
// the map-valued owner slice elements and their logical map headers.
func httpGroupedBaseBudget(ownerCount, limit int) (int, error) {
	total := 0
	if ownerCount < 0 || !chargeHTTPSelection(&total, limit, httpGroupedSelectionBytes, httpProofMapBytes) || ownerCount > (limit-total)/httpProofMapBytes {
		return 0, errHTTPSelectionLimit
	}
	if !chargeHTTPSelection(&total, limit, ownerCount*httpProofMapBytes) || ownerCount > (limit-total)/httpProofMapBytes || !chargeHTTPSelection(&total, limit, ownerCount*httpProofMapBytes) {
		return 0, errHTTPSelectionLimit
	}
	return total, nil
}

// HTTPOriginalOwnersBudget uses a static captured-candidate upper bound rather
// than mutable match results. Every inherited proof is a subset of this packet's
// candidates, irrespective of the common owner snapshots or subsequent policy
// withdrawals. No metadata adapter, map, slice or closure is allocated here.
func (h *Hunter) HTTPOriginalOwnersBudget(snapshot httpcapture.HTTPSelectionSnapshot, ownerCount int) (int, error) {
	packet, ok := snapshot.(*httpSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != h.applicationFilter {
		return 0, errHTTPSelectionScope
	}
	af := packet.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	limit := int(^uint(0) >> 1)
	total, err := httpGroupedBaseBudget(ownerCount, limit)
	if err != nil {
		return 0, err
	}
	for _, candidate := range packet.direct {
		if !chargeHTTPSelection(&total, limit, httpProofEntryBytes, len(candidate.id)) {
			return 0, errHTTPSelectionLimit
		}
	}
	perOwner := 0
	for _, candidate := range packet.candidates {
		if !chargeHTTPSelection(&perOwner, limit, httpProofEntryBytes, len(candidate.id)) {
			return 0, errHTTPSelectionLimit
		}
	}
	if packet.unfiltered && !chargeHTTPSelection(&perOwner, limit, httpProofEntryBytes, len(unfilteredSelection)) {
		return 0, errHTTPSelectionLimit
	}
	if perOwner != 0 && ownerCount > (limit-total)/perOwner {
		return 0, errHTTPSelectionLimit
	}
	if !chargeHTTPSelection(&total, limit, ownerCount*perOwner) {
		return 0, errHTTPSelectionLimit
	}
	return total, nil
}

var _ httpcapture.HTTPGroupedSelectionBudgetProvider = (*Hunter)(nil)

func (h *Hunter) SelectHTTPOriginalOwners(snapshot httpcapture.HTTPSelectionSnapshot, owners []httpcapture.HTTPOwnerSelection, limit int) (httpcapture.HTTPSelectedContribution, error) {
	packet, ok := snapshot.(*httpSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != h.applicationFilter {
		return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionScope
	}
	for _, owner := range owners {
		shared, valid := owner.Common.(*httpSelectionSnapshot)
		if !valid || shared == nil || shared.owner != packet.owner || owner.Metadata == nil {
			return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionScope
		}
	}
	af := packet.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	current := func(candidate httpSelectionIdentity) bool {
		fingerprint, exists := af.selectionFingerprints[candidate.id]
		return exists && fingerprint == candidate.lifetime
	}
	matching := func(shared *httpSelectionSnapshot, metadata *types.HTTPMetadata, visit func(string, [32]byte) bool) bool {
		for _, candidate := range shared.candidates {
			at := sort.Search(len(packet.candidates), func(i int) bool { return packet.candidates[i].id >= candidate.id })
			if at < len(packet.candidates) && sameHTTPCandidate(packet.candidates[at], candidate) && current(candidate.httpSelectionIdentity) && httpCandidateMatches(candidate, metadata) {
				if !visit(candidate.id, candidate.lifetime) {
					return false
				}
			}
		}
		if packet.unfiltered && shared.unfiltered && packet.unfilteredLifetime == shared.unfilteredLifetime && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow && af.unfilteredSelectionFingerprint == shared.unfilteredLifetime {
			return visit(unfilteredSelection, shared.unfilteredLifetime)
		}
		return true
	}
	total, err := httpGroupedBaseBudget(len(owners), limit)
	if err != nil {
		return httpcapture.HTTPSelectedContribution{}, err
	}
	directCount := 0
	for _, candidate := range packet.direct {
		if current(candidate) {
			if !chargeHTTPSelection(&total, limit, httpProofEntryBytes, len(candidate.id)) {
				return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionLimit
			}
			directCount++
		}
	}
	allOwners := len(owners) != 0
	for _, owner := range owners {
		count := 0
		if !matching(owner.Common.(*httpSelectionSnapshot), owner.Metadata, func(id string, _ [32]byte) bool {
			count++
			return chargeHTTPSelection(&total, limit, httpProofEntryBytes, len(id))
		}) {
			return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionLimit
		}
		allOwners = allOwners && count != 0
	}
	unfiltered := packet.unfiltered && len(af.selectionFingerprints) == 0 && af.noFilterPolicy == NoFilterPolicyAllow && af.unfilteredSelectionFingerprint == packet.unfilteredLifetime
	if directCount == 0 && !unfiltered && !allOwners {
		return httpcapture.HTTPSelectedContribution{}, nil
	}
	selection := httpPacketSelection{direct: make(capturepolicy.FilterSelectionProof, directCount), owners: make([]capturepolicy.FilterSelectionProof, len(owners))}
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
		matching(owner.Common.(*httpSelectionSnapshot), owner.Metadata, func(id string, lifetime [32]byte) bool { proof[strings.Clone(id)] = lifetime; return true })
		selection.owners[index] = proof
	}
	retained := func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool, release func()) error {
		return h.forwardSelectedHTTPPacket(info, metadata, selection, localGuard, release)
	}
	return httpcapture.HTTPSelectedContribution{Bytes: total, ForwardRetained: retained, Forward: func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool) error {
		return retained(info, metadata, localGuard, nil)
	}}, nil
}

var _ httpcapture.HTTPGroupedSelectionProvider = (*Hunter)(nil)

func (s *httpSelectionSnapshot) IndependentSnapshotSize() int {
	if s == nil {
		return -1
	}
	size := httpSelectionBaseBytes
	limit := int(^uint(0) >> 1)
	for _, direct := range s.direct {
		if !chargeHTTPSelection(&size, limit, httpSelectionIdentityBytes, len(direct.id)) {
			return -1
		}
	}
	return size
}
func (s *httpSelectionSnapshot) IndependentSnapshot(limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	size := s.IndependentSnapshotSize()
	if size < 0 || size > limit {
		return nil, errHTTPSelectionLimit
	}
	result := &httpSelectionSnapshot{owner: s.owner, bytes: size, unfiltered: s.unfiltered, unfilteredLifetime: s.unfilteredLifetime, direct: make([]httpSelectionIdentity, len(s.direct))}
	for i, direct := range s.direct {
		result.direct[i] = httpSelectionIdentity{id: strings.Clone(direct.id), lifetime: direct.lifetime}
	}
	return result, nil
}

func httpCandidateMatches(c httpSelectionCandidate, m *types.HTTPMetadata) bool {
	switch c.kind {
	case management.FilterType_FILTER_HTTP_HOST:
		return httpcapture.MatchSelectionHost(c.pattern, m)
	case management.FilterType_FILTER_HTTP_URL:
		return httpcapture.MatchSelectionURL(c.pattern, m, false)
	}
	return false
}
