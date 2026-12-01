//go:build hunter || tap || all

package hunter

import (
	"context"
	"errors"
	"sort"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// DNSPacketPublisher transfers an original to custody, checking its guard at
// admission and final sealing and invoking release exactly once on completion.
type DNSPacketPublisher func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error

// DNSPacketSelectionProvider combines captured management authority with an
// optional immutable local domain predicate over each original's message owners.
type DNSPacketSelectionProvider struct {
	filter            *ApplicationFilter
	local             *dnsLocalSelection
	observe           func(dnscapture.PacketMessage)
	publish           DNSPacketPublisher
	publishDetached   func(context.Context, capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error
	prepareCompletion func() bool
	completion        func(capture.PacketInfo, dnscapture.PacketMessage, bool)
	report            func(string, uint64)
}

type dnsLocalSelection struct{ domains []string }

// SetDNSTCPCompletionPublisher installs optional native message output before
// capture. Optional preparation may settle earlier outputs outside the matcher
// lock. The publisher runs under rechecked authority and must not call the
// matcher or retain its borrowed inputs.
func (p *DNSPacketSelectionProvider) SetDNSTCPCompletionPublisher(prepare func() bool, publish func(capture.PacketInfo, dnscapture.PacketMessage, bool)) {
	p.prepareCompletion = prepare
	p.completion = publish
}

// NewDNSPacketSelectionProvider clones local patterns into one immutable run
// owner. The observer borrows each validated completed message before selection.
// Native processing must join before the matcher and publisher owners close.
func NewDNSPacketSelectionProvider(filter *ApplicationFilter, localDomains []string, observe func(dnscapture.PacketMessage), publish DNSPacketPublisher, report func(string, uint64)) *DNSPacketSelectionProvider {
	var local *dnsLocalSelection
	if len(localDomains) != 0 {
		local = &dnsLocalSelection{domains: make([]string, len(localDomains))}
		for i, domain := range localDomains {
			local.domains[i] = strings.Clone(domain)
		}
	}
	return &DNSPacketSelectionProvider{filter: filter, local: local, observe: observe, publish: publish, report: report}
}

var errDNSSelectionScope = errors.New("DNS selection belongs to another matcher or input")
var errDNSSelectionLimit = errors.New("DNS selection exceeds supplied metadata limit")

type dnsSelectionIdentity struct {
	id       string
	lifetime [32]byte
}
type dnsSelectionCandidate struct {
	dnsSelectionIdentity
	pattern string
}
type dnsSelectionSnapshot struct {
	owner      *ApplicationFilter
	local      *dnsLocalSelection
	candidates []dnsSelectionCandidate
	direct     []dnsSelectionIdentity
	completion bool
	unfiltered [32]byte
	bytes      int
}

func (s *dnsSelectionSnapshot) Bytes() int {
	if s == nil {
		return 0
	}
	return s.bytes
}

func dnsCharge(total *int, limit int, amounts ...int) bool {
	for _, n := range amounts {
		if n < 0 || *total > limit || n > limit-*total {
			return false
		}
		*total += n
	}
	return true
}

func (af *ApplicationFilter) dnsSnapshotBudgetLocked(info capture.PacketInfo, limit int) (total, candidates, direct int, err error) {
	if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionSnapshot{}))) {
		return 0, 0, 0, errDNSSelectionLimit
	}
	src, dst := httpPacketAddresses(info)
	for _, r := range af.dnsSelectionRules {
		if r.kind == management.FilterType_FILTER_IP_ADDRESS {
			if !(r.address.IsValid() && (r.address == src || r.address == dst) || r.prefix.IsValid() && (r.prefix.Contains(src) || r.prefix.Contains(dst))) {
				continue
			}
			if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(r.id)) {
				return 0, 0, 0, errDNSSelectionLimit
			}
			direct++
		} else {
			if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionCandidate{})), len(r.id), len(r.pattern)) {
				return 0, 0, 0, errDNSSelectionLimit
			}
			candidates++
		}
	}
	return
}

func (p *DNSPacketSelectionProvider) DNSPacketSnapshotBudget(info capture.PacketInfo, limit int) (int, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return 0, errDNSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, _, _, err := af.dnsSnapshotBudgetLocked(info, limit)
	return n, err
}

func (p *DNSPacketSelectionProvider) SnapshotDNSPacket(info capture.PacketInfo, limit int) (dnscapture.PacketSelectionSnapshot, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return nil, errDNSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, nc, nd, err := af.dnsSnapshotBudgetLocked(info, limit)
	if err != nil {
		return nil, err
	}
	s := &dnsSelectionSnapshot{owner: af, local: p.local, bytes: n, candidates: make([]dnsSelectionCandidate, 0, nc), direct: make([]dnsSelectionIdentity, 0, nd), completion: p.completion != nil}
	if af.allowsUnfilteredLocked() {
		s.unfiltered = af.unfilteredSelectionFingerprint
	}
	src, dst := httpPacketAddresses(info)
	for _, r := range af.dnsSelectionRules {
		id := dnsSelectionIdentity{id: r.id, lifetime: r.lifetime}
		if r.kind == management.FilterType_FILTER_IP_ADDRESS {
			if r.address.IsValid() && (r.address == src || r.address == dst) || r.prefix.IsValid() && (r.prefix.Contains(src) || r.prefix.Contains(dst)) {
				id.id = strings.Clone(id.id)
				s.direct = append(s.direct, id)
			}
		} else {
			id.id = strings.Clone(id.id)
			s.candidates = append(s.candidates, dnsSelectionCandidate{dnsSelectionIdentity: id, pattern: strings.Clone(r.pattern)})
		}
	}
	sort.Slice(s.candidates, func(i, j int) bool { return s.candidates[i].id < s.candidates[j].id })
	if s.completion {
		sort.Slice(s.direct, func(i, j int) bool { return s.direct[i].id < s.direct[j].id })
	}
	return s, nil
}

func (s *dnsSelectionSnapshot) Intersect(other dnscapture.PacketSelectionSnapshot, limit int) (dnscapture.PacketSelectionSnapshot, error) {
	next, ok := other.(*dnsSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner || s.local != next.local || s.completion != next.completion {
		return nil, errDNSSelectionScope
	}
	total, count := 0, 0
	if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionSnapshot{}))) {
		return nil, errDNSSelectionLimit
	}
	visit := func(fn func(dnsSelectionCandidate) bool) bool {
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
			if a == b && !fn(a) {
				return false
			}
			i++
			j++
		}
		return true
	}
	if !visit(func(c dnsSelectionCandidate) bool {
		count++
		return dnsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id), len(c.pattern))
	}) {
		return nil, errDNSSelectionLimit
	}
	// Native completed-message output needs an IP match held by every
	// contributor. Match the captured rule ID and lifetime, not only the IP tuple.
	visitDirect := func(fn func(dnsSelectionIdentity) bool) bool {
		if !s.completion {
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
			if a == b && !fn(a) {
				return false
			}
			i++
			j++
		}
		return true
	}
	direct := 0
	if !visitDirect(func(candidate dnsSelectionIdentity) bool {
		direct++
		return dnsCharge(&total, limit, int(unsafe.Sizeof(candidate)), len(candidate.id))
	}) {
		return nil, errDNSSelectionLimit
	}
	r := &dnsSelectionSnapshot{owner: s.owner, local: s.local, bytes: total, candidates: make([]dnsSelectionCandidate, 0, count), completion: s.completion}
	if direct != 0 {
		r.direct = make([]dnsSelectionIdentity, 0, direct)
		visitDirect(func(candidate dnsSelectionIdentity) bool {
			candidate.id = strings.Clone(candidate.id)
			r.direct = append(r.direct, candidate)
			return true
		})
	}
	if s.unfiltered == next.unfiltered {
		r.unfiltered = s.unfiltered
	}
	visit(func(c dnsSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		r.candidates = append(r.candidates, c)
		return true
	})
	return r, nil
}

func (p *DNSPacketSelectionProvider) ObserveDNSTCPCompletion(snapshot dnscapture.PacketSelectionSnapshot, proof dnscapture.PacketMessageProof, message dnscapture.PacketMessage, info capture.PacketInfo) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if p.completion == nil || !ok || s == nil || s.owner != p.filter || s.local != p.local || !s.completion {
		return
	}
	m, validProof := proof.(*dnsMessageProof)
	if m != nil && (m.owner != s.owner || m.local != s.local) {
		return
	}
	if s.local != nil && (!validProof || m == nil || !m.localMatched) {
		return
	}
	af := s.owner
	af.mu.RLock()
	selected, filtered := currentDNSCompletionSelection(s, m)
	if !selected {
		af.mu.RUnlock()
		return
	}
	if p.prepareCompletion != nil {
		af.mu.RUnlock()
		if !p.prepareCompletion() {
			return
		}
		af.mu.RLock()
		selected, filtered = currentDNSCompletionSelection(s, m)
	}
	defer af.mu.RUnlock()
	if selected {
		p.completion(info, message, filtered)
	}
}

func currentDNSCompletionSelection(s *dnsSelectionSnapshot, m *dnsMessageProof) (selected, filtered bool) {
	af := s.owner
	for _, candidate := range s.direct {
		if candidate.lifetime != ([32]byte{}) && af.selectionFingerprints[candidate.id] == candidate.lifetime {
			return true, true
		}
	}
	if m == nil {
		return false, false
	}
	for id, token := range m.tokens {
		if id != unfilteredSelection && token != ([32]byte{}) && af.selectionFingerprints[id] == token {
			return true, true
		}
	}
	if token := m.tokens[unfilteredSelection]; token != ([32]byte{}) && token == s.unfiltered &&
		af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == token {
		return true, s.local != nil
	}
	return false, false
}

type dnsMessageProof struct {
	owner        *ApplicationFilter
	local        *dnsLocalSelection
	localMatched bool
	tokens       capturepolicy.FilterSelectionProof
	bytes        int
}

func (p *dnsMessageProof) Bytes() int {
	if p == nil {
		return 0
	}
	return p.bytes
}

func dnsProofBudget(s *dnsSelectionSnapshot, limit int) (int, error) {
	total := 0
	if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsMessageProof{}))) {
		return 0, errDNSSelectionLimit
	}
	for _, c := range s.candidates {
		if !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(c.id)) {
			return 0, errDNSSelectionLimit
		}
	}
	if s.unfiltered != ([32]byte{}) && !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errDNSSelectionLimit
	}
	return total, nil
}
func (p *DNSPacketSelectionProvider) DNSMessageProofBudget(snapshot dnscapture.PacketSelectionSnapshot, limit int) (int, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return 0, errDNSSelectionScope
	}
	return dnsProofBudget(s, limit)
}
func (p *DNSPacketSelectionProvider) SelectDNSMessage(snapshot dnscapture.PacketSelectionSnapshot, message dnscapture.PacketMessage, limit int) (dnscapture.PacketMessageProof, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return nil, errDNSSelectionScope
	}
	budget, err := dnsProofBudget(s, limit)
	if err != nil {
		return nil, err
	}
	if !dnscapture.ValidateWire(message.Wire) {
		return nil, nil
	}
	if p.observe != nil {
		p.observe(message)
	}
	localMatched := p.local == nil
	if p.local != nil {
		dnscapture.VisitSelectionNames(message.Wire, func(domain string) {
			localMatched = localMatched || filtering.MatchAnyDomainGlob(p.local.domains, domain)
		})
		if !localMatched {
			return nil, nil
		}
	}
	af := s.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	current := func(c dnsSelectionIdentity) bool {
		return af.selectionFingerprints[c.id] == c.lifetime && c.lifetime != ([32]byte{})
	}
	matched := func(c dnsSelectionCandidate) bool {
		if !current(c.dnsSelectionIdentity) {
			return false
		}
		found := false
		dnscapture.VisitSelectionNames(message.Wire, func(domain string) { found = found || filtering.MatchDomainGlob(c.pattern, domain) })
		return found
	}
	count := 0
	for _, c := range s.candidates {
		if matched(c) {
			count++
		}
	}
	unfiltered := s.unfiltered != ([32]byte{}) && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == s.unfiltered
	if count == 0 && !unfiltered && p.local == nil {
		return nil, nil
	}
	capacity := count
	if unfiltered {
		capacity++
	}
	proof := &dnsMessageProof{owner: af, local: p.local, localMatched: localMatched, bytes: budget, tokens: make(capturepolicy.FilterSelectionProof, capacity)}
	for _, c := range s.candidates {
		if matched(c) {
			proof.tokens[strings.Clone(c.id)] = c.lifetime
		}
	}
	if unfiltered {
		proof.tokens[unfilteredSelection] = s.unfiltered
	}
	return proof, nil
}

const dnsGroupedSelectionBytes = int(unsafe.Sizeof(httpPacketSelection{})) + int(unsafe.Sizeof((*DNSPacketSelectionProvider)(nil))) + int(unsafe.Sizeof(dnscapture.PacketSelectedContribution{})) + 2*int(unsafe.Sizeof((func())(nil)))

func (p *DNSPacketSelectionProvider) DNSOriginalOwnersBudget(snapshot dnscapture.PacketSelectionSnapshot, ownerCount, limit int) (int, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return 0, errDNSSelectionScope
	}
	total, err := packetGroupedBaseBudget(ownerCount, limit, dnsGroupedSelectionBytes)
	if err != nil || !dnsCharge(&total, limit, int(unsafe.Sizeof(DNSPacketSelectionProvider{}))) {
		return 0, errDNSSelectionLimit
	}
	for _, c := range s.direct {
		if !dnsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id)) {
			return 0, errDNSSelectionLimit
		}
	}
	if s.unfiltered != ([32]byte{}) && !dnsCharge(&total, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errDNSSelectionLimit
	}
	perOwner := 0
	for _, c := range s.candidates {
		if !dnsCharge(&perOwner, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(c.id)) {
			return 0, errDNSSelectionLimit
		}
	}
	if s.unfiltered != ([32]byte{}) && !dnsCharge(&perOwner, limit, int(unsafe.Sizeof(dnsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errDNSSelectionLimit
	}
	if perOwner != 0 && (ownerCount < 0 || ownerCount > (limit-total)/perOwner) {
		return 0, errDNSSelectionLimit
	}
	if !dnsCharge(&total, limit, ownerCount*perOwner) {
		return 0, errDNSSelectionLimit
	}
	return total, nil
}
func (p *DNSPacketSelectionProvider) SelectDNSOriginalOwners(snapshot dnscapture.PacketSelectionSnapshot, owners []dnscapture.PacketMessageProof, limit int) (dnscapture.PacketSelectedContribution, error) {
	if p.publish == nil {
		return dnscapture.PacketSelectedContribution{}, errDNSSelectionScope
	}
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return dnscapture.PacketSelectedContribution{}, errDNSSelectionScope
	}
	n, err := p.DNSOriginalOwnersBudget(snapshot, len(owners), limit)
	if err != nil {
		return dnscapture.PacketSelectedContribution{}, err
	}
	// Validate every borrowed proof before constructing retained output evidence.
	for _, owner := range owners {
		if owner == nil {
			continue
		}
		proof, ok := owner.(*dnsMessageProof)
		if !ok || proof == nil || proof.owner != s.owner || proof.local != s.local {
			return dnscapture.PacketSelectedContribution{}, errDNSSelectionScope
		}
	}
	if p.local != nil {
		if len(owners) == 0 {
			return dnscapture.PacketSelectedContribution{}, nil
		}
		for _, owner := range owners {
			if owner == nil || !owner.(*dnsMessageProof).localMatched {
				return dnscapture.PacketSelectedContribution{}, nil
			}
		}
	}
	af := s.owner
	af.mu.RLock()
	current := func(id string, token [32]byte) bool {
		return token != ([32]byte{}) && af.selectionFingerprints[id] == token
	}
	unfiltered := s.unfiltered != ([32]byte{}) && af.allowsUnfilteredLocked() && af.unfilteredSelectionFingerprint == s.unfiltered
	directCount := 0
	for _, c := range s.direct {
		if current(c.id, c.lifetime) {
			directCount++
		}
	}
	visitOwner := func(owner dnscapture.PacketMessageProof, visit func(dnsSelectionIdentity)) int {
		if owner == nil {
			return 0
		}
		proof := owner.(*dnsMessageProof)
		count := 0
		for _, c := range s.candidates {
			if token, present := proof.tokens[c.id]; present && token == c.lifetime && current(c.id, token) {
				count++
				if visit != nil {
					visit(c.dnsSelectionIdentity)
				}
			}
		}
		if token, present := proof.tokens[unfilteredSelection]; present && token == s.unfiltered && unfiltered {
			count++
			if visit != nil {
				visit(dnsSelectionIdentity{id: unfilteredSelection, lifetime: token})
			}
		}
		return count
	}
	allOwners := len(owners) != 0
	for _, owner := range owners {
		allOwners = visitOwner(owner, nil) != 0 && allOwners
	}
	if directCount == 0 && !unfiltered && !allOwners {
		af.mu.RUnlock()
		return dnscapture.PacketSelectedContribution{}, nil
	}
	// Construct owned evidence only after a positive, current all-owner check.
	selection := httpPacketSelection{direct: make(capturepolicy.FilterSelectionProof, directCount), owners: make([]capturepolicy.FilterSelectionProof, len(owners))}
	if unfiltered {
		selection.unfiltered = s.unfiltered
	}
	for _, candidate := range s.direct {
		if current(candidate.id, candidate.lifetime) {
			selection.direct[strings.Clone(candidate.id)] = candidate.lifetime
		}
	}
	for i, owner := range owners {
		count := visitOwner(owner, nil)
		if count == 0 {
			continue
		}
		proof := make(capturepolicy.FilterSelectionProof, count)
		visitOwner(owner, func(candidate dnsSelectionIdentity) { proof[strings.Clone(candidate.id)] = candidate.lifetime })
		selection.owners[i] = proof
	}
	af.mu.RUnlock()
	publish := func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
		check := func(e *pipeline.PacketEnvelope) bool {
			if guard != nil && !guard() {
				return false
			}
			matched, direct, inherited := af.currentHTTPPacketSelection(selection)
			if !matched {
				return false
			}
			if e.LocalSelection == nil {
				e.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(selection.direct), Owners: make([]pipeline.SelectionTokenSet, len(selection.owners))}
				for i, p := range selection.owners {
					e.LocalSelection.Owners[i] = pipeline.SelectionTokenSet(p)
				}
				if selection.unfiltered != ([32]byte{}) {
					e.LocalSelection.Direct = make(pipeline.SelectionTokenSet, len(selection.direct)+1)
					for id, token := range selection.direct {
						e.LocalSelection.Direct[id] = token
					}
					e.LocalSelection.Direct[unfilteredSelection] = selection.unfiltered
				}
				e.LocalSelection = e.LocalSelection.Clone()
			}
			e.DirectMatchedFilterIDs, e.InheritedMatchedFilterIDs = direct, inherited
			e.MatchedFilterIDs = append(append(e.MatchedFilterIDs[:0], direct...), inherited...)
			sort.Strings(e.MatchedFilterIDs)
			if len(e.MatchedFilterIDs) != 0 {
				e.Stages = e.Stages.With(pipeline.StageFiltered)
			}
			return true
		}
		if ctx != nil && p.publishDetached != nil {
			return p.publishDetached(ctx, info, metadata, check, release)
		}
		return p.publish(info, metadata, check, release)
	}
	contribution := dnscapture.PacketSelectedContribution{Bytes: n, ForwardRetained: func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
		return publish(nil, info, metadata, guard, release)
	}}
	if p.publishDetached != nil {
		contribution.ForwardDetached = publish
	}
	return contribution, nil
}

func (p *DNSPacketSelectionProvider) RecordDNSLoss(reason string, packets uint64) {
	if p.report != nil {
		p.report(reason, packets)
	}
}

var _ dnscapture.PacketSelectionProvider = (*DNSPacketSelectionProvider)(nil)
