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
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// TLSPacketPublisher admits a retained original and reevaluates selection at
// admission and final sealing. It owns release after either acceptance or refusal.
type TLSPacketPublisher func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error

// TLSPacketSelectionProvider bridges immutable captured policy to native TLS
// framing. A configured local filter is an additional requirement for every
// message owner, including when IP or empty-policy selection authorizes raw bytes.
type TLSPacketSelectionProvider struct {
	filter          *ApplicationFilter
	local           *tlscapture.ContentFilter
	publish         TLSPacketPublisher
	publishDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error
	report          func(string, uint64)
	publishHello    func(tlscapture.ClientHelloCompletion)
}

// NewTLSPacketSelectionProvider borrows the matcher and optional immutable,
// run-owned local filter. The caller must join native processing before closing
// these owners. The publisher must preserve ErrPacketSelectionRejected on refusal.
func NewTLSPacketSelectionProvider(filter *ApplicationFilter, local *tlscapture.ContentFilter, publish TLSPacketPublisher, report func(string, uint64)) *TLSPacketSelectionProvider {
	if local != nil && !local.HasFilters() {
		local = nil
	}
	return &TLSPacketSelectionProvider{filter: filter, local: local, publish: publish, report: report}
}

var errTLSSelectionScope = errors.New("TLS selection belongs to another matcher or input")
var errTLSSelectionLimit = errors.New("TLS selection exceeds supplied metadata limit")

type tlsSelectionIdentity struct {
	id       string
	lifetime [32]byte
}
type tlsSelectionCandidate struct {
	tlsSelectionIdentity
	kind    management.FilterType
	pattern string
}
type tlsSelectionSnapshot struct {
	owner      *ApplicationFilter
	local      *tlscapture.ContentFilter
	candidates []tlsSelectionCandidate
	direct     []tlsSelectionIdentity
	unfiltered [32]byte
	hello      bool
	bytes      int
}

func (s *tlsSelectionSnapshot) Bytes() int {
	if s == nil {
		return 0
	}
	return s.bytes
}

func tlsCharge(total *int, limit int, amounts ...int) bool {
	for _, n := range amounts {
		if n < 0 || *total > limit || n > limit-*total {
			return false
		}
		*total += n
	}
	return true
}

func (af *ApplicationFilter) tlsSnapshotBudgetLocked(info capture.PacketInfo, limit int) (total, candidates, direct int, err error) {
	if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionSnapshot{}))) {
		return 0, 0, 0, errTLSSelectionLimit
	}
	src, dst := httpPacketAddresses(info)
	for _, r := range af.tlsSelectionRules {
		if r.kind == management.FilterType_FILTER_IP_ADDRESS {
			if !(r.address.IsValid() && (r.address == src || r.address == dst) || r.prefix.IsValid() && (r.prefix.Contains(src) || r.prefix.Contains(dst))) {
				continue
			}
			if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(r.id)) {
				return 0, 0, 0, errTLSSelectionLimit
			}
			direct++
		} else {
			if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionCandidate{})), len(r.id), len(r.pattern)) {
				return 0, 0, 0, errTLSSelectionLimit
			}
			candidates++
		}
	}
	return
}

func (p *TLSPacketSelectionProvider) TLSPacketSnapshotBudget(info capture.PacketInfo, limit int) (int, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return 0, errTLSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, _, _, err := af.tlsSnapshotBudgetLocked(info, limit)
	return n, err
}

func (p *TLSPacketSelectionProvider) SnapshotTLSPacket(info capture.PacketInfo, limit int) (tlscapture.PacketSelectionSnapshot, error) {
	af := p.filter
	if af == nil || info.Packet == nil {
		return nil, errTLSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, nc, nd, err := af.tlsSnapshotBudgetLocked(info, limit)
	if err != nil {
		return nil, err
	}
	s := &tlsSelectionSnapshot{owner: af, local: p.local, bytes: n, candidates: make([]tlsSelectionCandidate, 0, nc), direct: make([]tlsSelectionIdentity, 0, nd), hello: p.ObservesTLSClientHellos()}
	if af.allowsUnfilteredLocked() {
		s.unfiltered = af.unfilteredSelectionFingerprint
	}
	src, dst := httpPacketAddresses(info)
	for _, r := range af.tlsSelectionRules {
		id := tlsSelectionIdentity{id: r.id, lifetime: r.lifetime}
		if r.kind == management.FilterType_FILTER_IP_ADDRESS {
			if r.address.IsValid() && (r.address == src || r.address == dst) || r.prefix.IsValid() && (r.prefix.Contains(src) || r.prefix.Contains(dst)) {
				id.id = strings.Clone(id.id)
				s.direct = append(s.direct, id)
			}
		} else {
			id.id = strings.Clone(id.id)
			s.candidates = append(s.candidates, tlsSelectionCandidate{tlsSelectionIdentity: id, kind: r.kind, pattern: strings.Clone(r.pattern)})
		}
	}
	sort.Slice(s.candidates, func(i, j int) bool { return s.candidates[i].id < s.candidates[j].id })
	if s.hello {
		sort.Slice(s.direct, func(i, j int) bool { return s.direct[i].id < s.direct[j].id })
	}
	return s, nil
}

func (s *tlsSelectionSnapshot) Intersect(other tlscapture.PacketSelectionSnapshot, limit int) (tlscapture.PacketSelectionSnapshot, error) {
	next, ok := other.(*tlsSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner || s.local != next.local {
		return nil, errTLSSelectionScope
	}
	total, count, ipCount := 0, 0, 0
	if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionSnapshot{}))) {
		return nil, errTLSSelectionLimit
	}
	visit := func(fn func(tlsSelectionCandidate) bool) bool {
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
	if !visit(func(c tlsSelectionCandidate) bool {
		count++
		return tlsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id), len(c.pattern))
	}) {
		return nil, errTLSSelectionLimit
	}
	if !s.visitCommonIPs(next, func(c tlsSelectionIdentity) bool {
		ipCount++
		return tlsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id))
	}) {
		return nil, errTLSSelectionLimit
	}
	r := &tlsSelectionSnapshot{owner: s.owner, local: s.local, bytes: total, candidates: make([]tlsSelectionCandidate, 0, count), direct: make([]tlsSelectionIdentity, 0, ipCount), hello: s.hello && next.hello}
	if s.unfiltered == next.unfiltered {
		r.unfiltered = s.unfiltered
	}
	visit(func(c tlsSelectionCandidate) bool {
		c.id, c.pattern = strings.Clone(c.id), strings.Clone(c.pattern)
		r.candidates = append(r.candidates, c)
		return true
	})
	s.visitCommonIPs(next, func(c tlsSelectionIdentity) bool {
		c.id = strings.Clone(c.id)
		r.direct = append(r.direct, c)
		return true
	})
	return r, nil
}

type tlsMessageProof struct {
	owner        *ApplicationFilter
	local        *tlscapture.ContentFilter
	localMatched bool
	tokens       capturepolicy.FilterSelectionProof
	bytes        int
}

func (p *tlsMessageProof) Bytes() int {
	if p == nil {
		return 0
	}
	return p.bytes
}

func tlsProofBudget(s *tlsSelectionSnapshot, limit int) (int, error) {
	total := 0
	if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsMessageProof{}))) {
		return 0, errTLSSelectionLimit
	}
	for _, c := range s.candidates {
		if !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(c.id)) {
			return 0, errTLSSelectionLimit
		}
	}
	if s.hello {
		for _, c := range s.direct {
			if !tlsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id)) {
				return 0, errTLSSelectionLimit
			}
		}
	}
	if s.unfiltered != ([32]byte{}) && !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errTLSSelectionLimit
	}
	return total, nil
}
func (p *TLSPacketSelectionProvider) TLSMessageProofBudget(snapshot tlscapture.PacketSelectionSnapshot, limit int) (int, error) {
	s, ok := snapshot.(*tlsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return 0, errTLSSelectionScope
	}
	return tlsProofBudget(s, limit)
}
func (p *TLSPacketSelectionProvider) SelectTLSMessage(snapshot tlscapture.PacketSelectionSnapshot, message tlscapture.PacketMessage, limit int) (tlscapture.PacketMessageProof, error) {
	s, ok := snapshot.(*tlsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return nil, errTLSSelectionScope
	}
	budget, err := tlsProofBudget(s, limit)
	if err != nil {
		return nil, err
	}
	metadata := message.Metadata
	if metadata == nil || metadata.HandshakeType != "ClientHello" && metadata.HandshakeType != "ServerHello" && metadata.HandshakeType != "HelloRetryRequest" {
		return nil, nil
	}
	af := s.owner
	af.mu.RLock()
	defer af.mu.RUnlock()
	current := func(c tlsSelectionIdentity) bool {
		return af.selectionFingerprints[c.id] == c.lifetime && c.lifetime != ([32]byte{})
	}
	matched := func(c tlsSelectionCandidate) bool {
		if !current(c.tlsSelectionIdentity) {
			return false
		}
		switch c.kind {
		case management.FilterType_FILTER_TLS_SNI:
			return metadata.SNI != "" && filtering.MatchDomainGlob(c.pattern, metadata.SNI)
		case management.FilterType_FILTER_TLS_JA3:
			return metadata.JA3Fingerprint != "" && strings.EqualFold(c.pattern, strings.TrimSpace(metadata.JA3Fingerprint))
		case management.FilterType_FILTER_TLS_JA3S:
			return metadata.JA3SFingerprint != "" && strings.EqualFold(c.pattern, strings.TrimSpace(metadata.JA3SFingerprint))
		case management.FilterType_FILTER_TLS_JA4:
			return metadata.JA4Fingerprint != "" && c.pattern == strings.TrimSpace(metadata.JA4Fingerprint)
		}
		return false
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
	if s.hello && metadata.ClientHelloObserved {
		for _, candidate := range s.direct {
			if current(candidate) {
				capacity++
			}
		}
	}
	proof := &tlsMessageProof{owner: af, local: p.local, localMatched: p.local == nil || p.local.Match(metadata), bytes: budget, tokens: make(capturepolicy.FilterSelectionProof, capacity)}
	for _, c := range s.candidates {
		if matched(c) {
			proof.tokens[strings.Clone(c.id)] = c.lifetime
		}
	}
	if unfiltered {
		proof.tokens[unfilteredSelection] = s.unfiltered
	}
	// Raw owner rules still use the original's direct IP evidence. A native
	// hello may also use an IP lifetime present on all its contributors.
	if s.hello && metadata.ClientHelloObserved && proof.localMatched {
		for _, candidate := range s.direct {
			if current(candidate) {
				proof.tokens[strings.Clone(candidate.id)] = candidate.lifetime
			}
		}
	}
	return proof, nil
}

const tlsGroupedSelectionBytes = int(unsafe.Sizeof(httpPacketSelection{})) + int(unsafe.Sizeof((*TLSPacketSelectionProvider)(nil))) + int(unsafe.Sizeof(tlscapture.PacketSelectedContribution{})) + 2*int(unsafe.Sizeof(uintptr(0)))

func (p *TLSPacketSelectionProvider) TLSOriginalOwnersBudget(snapshot tlscapture.PacketSelectionSnapshot, ownerCount, limit int) (int, error) {
	s, ok := snapshot.(*tlsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return 0, errTLSSelectionScope
	}
	total, err := packetGroupedBaseBudget(ownerCount, limit, tlsGroupedSelectionBytes)
	if err != nil || !tlsCharge(&total, limit, int(unsafe.Sizeof(TLSPacketSelectionProvider{}))) {
		return 0, errTLSSelectionLimit
	}
	for _, c := range s.direct {
		if !tlsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id)) {
			return 0, errTLSSelectionLimit
		}
	}
	if s.unfiltered != ([32]byte{}) && !tlsCharge(&total, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errTLSSelectionLimit
	}
	perOwner := 0
	for _, c := range s.candidates {
		if !tlsCharge(&perOwner, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(c.id)) {
			return 0, errTLSSelectionLimit
		}
	}
	if s.unfiltered != ([32]byte{}) && !tlsCharge(&perOwner, limit, int(unsafe.Sizeof(tlsSelectionIdentity{})), len(unfilteredSelection)) {
		return 0, errTLSSelectionLimit
	}
	if perOwner != 0 && (ownerCount < 0 || ownerCount > (limit-total)/perOwner) {
		return 0, errTLSSelectionLimit
	}
	if !tlsCharge(&total, limit, ownerCount*perOwner) {
		return 0, errTLSSelectionLimit
	}
	return total, nil
}
func (p *TLSPacketSelectionProvider) SelectTLSOriginalOwners(snapshot tlscapture.PacketSelectionSnapshot, owners []tlscapture.PacketMessageProof, limit int) (tlscapture.PacketSelectedContribution, error) {
	if p.publish == nil {
		return tlscapture.PacketSelectedContribution{}, errTLSSelectionScope
	}
	s, ok := snapshot.(*tlsSelectionSnapshot)
	if !ok || s == nil || s.owner != p.filter || s.local != p.local {
		return tlscapture.PacketSelectedContribution{}, errTLSSelectionScope
	}
	n, err := p.TLSOriginalOwnersBudget(snapshot, len(owners), limit)
	if err != nil {
		return tlscapture.PacketSelectedContribution{}, err
	}
	// Validate every borrowed proof before constructing retained output evidence.
	for _, owner := range owners {
		if owner == nil {
			continue
		}
		proof, ok := owner.(*tlsMessageProof)
		if !ok || proof == nil || proof.owner != s.owner || proof.local != s.local {
			return tlscapture.PacketSelectedContribution{}, errTLSSelectionScope
		}
	}
	if p.local != nil {
		if len(owners) == 0 {
			return tlscapture.PacketSelectedContribution{}, nil
		}
		for _, owner := range owners {
			if owner == nil || !owner.(*tlsMessageProof).localMatched {
				return tlscapture.PacketSelectedContribution{}, nil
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
	for _, candidate := range s.direct {
		if current(candidate.id, candidate.lifetime) {
			directCount++
		}
	}
	visitOwner := func(owner tlscapture.PacketMessageProof, visit func(tlsSelectionIdentity)) int {
		if owner == nil {
			return 0
		}
		proof := owner.(*tlsMessageProof)
		count := 0
		for _, candidate := range s.candidates {
			if token, present := proof.tokens[candidate.id]; present && token == candidate.lifetime && current(candidate.id, token) {
				count++
				if visit != nil {
					visit(candidate.tlsSelectionIdentity)
				}
			}
		}
		if token, present := proof.tokens[unfilteredSelection]; present && token == s.unfiltered && unfiltered {
			count++
			if visit != nil {
				visit(tlsSelectionIdentity{id: unfilteredSelection, lifetime: token})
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
		return tlscapture.PacketSelectedContribution{}, nil
	}
	// Count and check before constructing retained evidence: an intentional
	// nonmatch must not clone source identities or allocate proof maps.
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
		visitOwner(owner, func(candidate tlsSelectionIdentity) { proof[strings.Clone(candidate.id)] = candidate.lifetime })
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
			e.DirectMatchedFilterIDs, e.InheritedMatchedFilterIDs = direct, inherited
			e.MatchedFilterIDs = append(append([]string(nil), direct...), inherited...)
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
	contribution := tlscapture.PacketSelectedContribution{Bytes: n, ForwardRetained: func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
		return publish(nil, info, metadata, guard, release)
	}}
	if p.publishDetached != nil {
		contribution.ForwardDetached = publish
	}
	return contribution, nil
}

func (p *TLSPacketSelectionProvider) RecordTLSLoss(reason string, packets uint64) {
	if p.report != nil {
		p.report(reason, packets)
	}
}

var _ tlscapture.PacketSelectionProvider = (*TLSPacketSelectionProvider)(nil)
