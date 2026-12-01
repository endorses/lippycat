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
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// HTTPPacketPublisher admits an original and reevaluates its guard at admission
// and final sealing. It invokes release exactly once on acceptance or refusal.
type HTTPPacketPublisher func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error

// HTTPPacketSelectionProvider retains captured management-rule lifetimes for
// native completed-message selection. The native processor owns local filters.
type HTTPPacketSelectionProvider struct {
	filter          *ApplicationFilter
	publish         HTTPPacketPublisher
	publishDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error
	report          func(string, uint64)
	request         func(httpcapture.RequestCompletion, bool)
}

// NewHTTPPacketSelectionProvider borrows the matcher and publisher for one run.
// Native workers and pending publications must join before those owners close.
func NewHTTPPacketSelectionProvider(af *ApplicationFilter, publish HTTPPacketPublisher, report func(string, uint64)) *HTTPPacketSelectionProvider {
	return &HTTPPacketSelectionProvider{filter: af, publish: publish, report: report}
}

// SetHTTPRequestPublisher installs normalized request output before capture.
// The publisher runs under current application authority.
func (p *HTTPPacketSelectionProvider) SetHTTPRequestPublisher(publish func(httpcapture.RequestCompletion, bool)) {
	p.request = publish
}

func (p *HTTPPacketSelectionProvider) ObservesHTTPRequestCompletions() bool {
	return p.request != nil
}

func (p *HTTPPacketSelectionProvider) ObserveHTTPRequestCompletion(snapshot httpcapture.HTTPSelectionSnapshot, request httpcapture.RequestCompletion) {
	s, ok := snapshot.(*httpSelectionSnapshot)
	if !ok || s == nil || !s.requests || s.owner != p.filter || p.request == nil || request.Metadata == nil {
		return
	}
	af := s.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	for _, candidate := range s.direct {
		if candidate.lifetime != ([32]byte{}) && af.selectionFingerprints[candidate.id] == candidate.lifetime {
			p.request(request, true)
			return
		}
	}
	for _, candidate := range s.candidates {
		if candidate.lifetime != ([32]byte{}) && af.selectionFingerprints[candidate.id] == candidate.lifetime &&
			httpCandidateMatches(candidate, request.Metadata) {
			p.request(request, true)
			return
		}
	}
	if s.unfiltered && s.unfilteredLifetime != ([32]byte{}) && af.allowsUnfilteredLocked() &&
		af.unfilteredSelectionFingerprint == s.unfilteredLifetime {
		p.request(request, false)
	}
}

var errHTTPSelectionScope = errors.New("http selection belongs to another matcher or input")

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
	requests           bool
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

// HTTPSnapshotSelectionBudget computes the owned snapshot representation without
// allocation. SnapshotHTTPSelection checks the same bound again under the policy
// lock; a policy change cannot allocate beyond the reservation it was offered.
func (p *HTTPPacketSelectionProvider) HTTPSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return 0, errHTTPSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	total, _, _, err := af.httpSnapshotSelectionBudgetLocked(info, limit)
	return total, err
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

func (p *HTTPPacketSelectionProvider) SnapshotHTTPSelection(info capture.PacketInfo, limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	af := p.filter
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
	s := &httpSelectionSnapshot{owner: af, bytes: total, candidates: make([]httpSelectionCandidate, 0, candidateCount), direct: make([]httpSelectionIdentity, 0, directCount), requests: p.request != nil}
	if af.allowsUnfilteredLocked() {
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

// Intersect retains common message predicates. A native request may use an IP
// lifetime present in every contributor. Original selection still uses only
// the IP evidence from its own original.
func (s *httpSelectionSnapshot) Intersect(other httpcapture.HTTPSelectionSnapshot, limit int) (httpcapture.HTTPSelectionSnapshot, error) {
	next, ok := other.(*httpSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner || s.requests != next.requests {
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
	visitDirect := func(apply func(httpSelectionIdentity) bool) bool {
		if !s.requests {
			return true
		}
		for i, j := 0, 0; i < len(s.direct) && j < len(next.direct); {
			a, b := s.direct[i], next.direct[j]
			if a.id < b.id {
				i++
				continue
			}
			if b.id < a.id {
				j++
				continue
			}
			if a == b && !apply(a) {
				return false
			}
			i++
			j++
		}
		return true
	}
	direct := 0
	if !visitDirect(func(c httpSelectionIdentity) bool {
		direct++
		return chargeHTTPSelection(&total, limit, httpSelectionIdentityBytes, len(c.id))
	}) {
		return nil, errHTTPSelectionLimit
	}
	result := &httpSelectionSnapshot{owner: s.owner, bytes: total, candidates: make([]httpSelectionCandidate, 0, count), unfiltered: s.unfiltered && next.unfiltered && s.unfilteredLifetime == next.unfilteredLifetime, unfilteredLifetime: s.unfilteredLifetime, requests: s.requests}
	if direct != 0 {
		result.direct = make([]httpSelectionIdentity, 0, direct)
		visitDirect(func(c httpSelectionIdentity) bool {
			c.id = strings.Clone(c.id)
			result.direct = append(result.direct, c)
			return true
		})
	}
	visit(func(c httpSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		result.candidates = append(result.candidates, c)
		return true
	})
	return result, nil
}

func (p *HTTPPacketSelectionProvider) SelectHTTPContribution(snapshot, common httpcapture.HTTPSelectionSnapshot, completed *types.HTTPMetadata) (httpcapture.HTTPSelectedContribution, error) {
	return p.SelectHTTPOriginalOwners(snapshot, []httpcapture.HTTPOwnerSelection{{Common: common, Metadata: completed}}, int(^uint(0)>>1))
}

var _ httpcapture.HTTPSelectionProvider = (*HTTPPacketSelectionProvider)(nil)

func (p *HTTPPacketSelectionProvider) SelectHTTPOriginal(snapshot httpcapture.HTTPSelectionSnapshot) (httpcapture.HTTPSelectedContribution, error) {
	return p.SelectHTTPOriginalOwners(snapshot, nil, int(^uint(0)>>1))
}

var _ httpcapture.HTTPOriginalSelectionProvider = (*HTTPPacketSelectionProvider)(nil)

const httpGroupedSelectionBytes = int(unsafe.Sizeof(httpPacketSelection{})) + int(unsafe.Sizeof((*HTTPPacketSelectionProvider)(nil))) + int(unsafe.Sizeof(httpcapture.HTTPSelectedContribution{})) + int(unsafe.Sizeof((func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error)(nil))) + int(unsafe.Sizeof((func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error)(nil))) + int(unsafe.Sizeof(HTTPPacketSelectionProvider{}))

func httpGroupedBaseBudget(ownerCount, limit int) (int, error) {
	return packetGroupedBaseBudget(ownerCount, limit, httpGroupedSelectionBytes)
}

// HTTPOriginalOwnersBudget uses a static captured-candidate upper bound rather
// than mutable match results. Every inherited proof is a subset of this packet's
// candidates, irrespective of the common owner snapshots or subsequent policy
// withdrawals. No metadata adapter, map, slice or closure is allocated here.
func (p *HTTPPacketSelectionProvider) HTTPOriginalOwnersBudget(snapshot httpcapture.HTTPSelectionSnapshot, ownerCount int) (int, error) {
	packet, ok := snapshot.(*httpSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != p.filter {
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
	if packet.unfiltered && !chargeHTTPSelection(&total, limit, httpProofEntryBytes, len(unfilteredSelection)) {
		return 0, errHTTPSelectionLimit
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

var _ httpcapture.HTTPGroupedSelectionBudgetProvider = (*HTTPPacketSelectionProvider)(nil)

func (p *HTTPPacketSelectionProvider) SelectHTTPOriginalOwners(snapshot httpcapture.HTTPSelectionSnapshot, owners []httpcapture.HTTPOwnerSelection, limit int) (httpcapture.HTTPSelectedContribution, error) {
	if p.publish == nil {
		return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionScope
	}
	packet, ok := snapshot.(*httpSelectionSnapshot)
	if !ok || packet == nil || packet.owner == nil || packet.owner != p.filter {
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
		if packet.unfiltered && shared.unfiltered && packet.unfilteredLifetime == shared.unfilteredLifetime && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == shared.unfilteredLifetime {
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
	unfiltered := packet.unfiltered && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == packet.unfilteredLifetime
	if unfiltered && !chargeHTTPSelection(&total, limit, httpProofEntryBytes, len(unfilteredSelection)) {
		return httpcapture.HTTPSelectedContribution{}, errHTTPSelectionLimit
	}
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
		return p.forwardSelectedHTTPPacket(info, metadata, selection, localGuard, release)
	}
	result := httpcapture.HTTPSelectedContribution{Bytes: total, ForwardRetained: retained, Forward: func(info capture.PacketInfo, metadata *data.PacketMetadata, localGuard func() bool) error {
		return retained(info, metadata, localGuard, nil)
	}}
	if p.publishDetached != nil {
		result.ForwardDetached = func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
			metadata = selectedHTTPMetadata(info, metadata, len(selection.owners), true)
			return p.publishDetached(ctx, info, metadata, p.httpSelectionCheck(selection, guard), release)
		}
	}
	return result, nil
}

var _ httpcapture.HTTPGroupedSelectionProvider = (*HTTPPacketSelectionProvider)(nil)

// RecordHTTPLoss reports analysis incidents separately from unpublished originals.
func (p *HTTPPacketSelectionProvider) RecordHTTPLoss(reason string, originals uint64) {
	if p.report != nil {
		p.report(reason, originals)
	}
}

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
