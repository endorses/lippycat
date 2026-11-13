//go:build hunter || all

package hunter

import (
	"errors"
	"sort"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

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
	candidates []dnsSelectionCandidate
	direct     []dnsSelectionIdentity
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

func (h *Hunter) DNSPacketSnapshotBudget(info capture.PacketInfo, limit int) (int, error) {
	af := h.applicationFilter
	if af == nil || info.Packet == nil {
		return 0, errDNSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, _, _, err := af.dnsSnapshotBudgetLocked(info, limit)
	return n, err
}

func (h *Hunter) SnapshotDNSPacket(info capture.PacketInfo, limit int) (dnscapture.PacketSelectionSnapshot, error) {
	af := h.applicationFilter
	if af == nil || info.Packet == nil {
		return nil, errDNSSelectionScope
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	n, nc, nd, err := af.dnsSnapshotBudgetLocked(info, limit)
	if err != nil {
		return nil, err
	}
	s := &dnsSelectionSnapshot{owner: af, bytes: n, candidates: make([]dnsSelectionCandidate, 0, nc), direct: make([]dnsSelectionIdentity, 0, nd)}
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
	return s, nil
}

func (s *dnsSelectionSnapshot) Intersect(other dnscapture.PacketSelectionSnapshot, limit int) (dnscapture.PacketSelectionSnapshot, error) {
	next, ok := other.(*dnsSelectionSnapshot)
	if !ok || s == nil || next == nil || s.owner != next.owner {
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
	r := &dnsSelectionSnapshot{owner: s.owner, bytes: total, candidates: make([]dnsSelectionCandidate, 0, count)}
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

type dnsMessageProof struct {
	owner  *ApplicationFilter
	tokens capturepolicy.FilterSelectionProof
	bytes  int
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
func (h *Hunter) DNSMessageProofBudget(snapshot dnscapture.PacketSelectionSnapshot, limit int) (int, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != h.applicationFilter {
		return 0, errDNSSelectionScope
	}
	return dnsProofBudget(s, limit)
}
func (h *Hunter) SelectDNSMessage(snapshot dnscapture.PacketSelectionSnapshot, message dnscapture.PacketMessage, limit int) (dnscapture.PacketMessageProof, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != h.applicationFilter {
		return nil, errDNSSelectionScope
	}
	budget, err := dnsProofBudget(s, limit)
	if err != nil {
		return nil, err
	}
	if !dnscapture.ValidateWire(message.Wire) {
		return nil, nil
	}
	if h.dnsProcessor != nil {
		h.dnsProcessor.AnalyzeMetadata(message.Metadata, message.CaptureInfo.Timestamp, message.TimestampKnown)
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
	if count == 0 && !unfiltered {
		return nil, nil
	}
	capacity := count
	if unfiltered {
		capacity++
	}
	p := &dnsMessageProof{owner: af, bytes: budget, tokens: make(capturepolicy.FilterSelectionProof, capacity)}
	for _, c := range s.candidates {
		if matched(c) {
			p.tokens[strings.Clone(c.id)] = c.lifetime
		}
	}
	if unfiltered {
		p.tokens[unfilteredSelection] = s.unfiltered
	}
	return p, nil
}

func (h *Hunter) DNSOriginalOwnersBudget(snapshot dnscapture.PacketSelectionSnapshot, ownerCount, limit int) (int, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != h.applicationFilter {
		return 0, errDNSSelectionScope
	}
	total, err := httpGroupedBaseBudget(ownerCount, limit)
	if err != nil {
		return 0, errDNSSelectionLimit
	}
	for _, c := range s.direct {
		if !dnsCharge(&total, limit, int(unsafe.Sizeof(c)), len(c.id)) {
			return 0, errDNSSelectionLimit
		}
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
func (h *Hunter) SelectDNSOriginalOwners(snapshot dnscapture.PacketSelectionSnapshot, owners []dnscapture.PacketMessageProof, limit int) (dnscapture.PacketSelectedContribution, error) {
	s, ok := snapshot.(*dnsSelectionSnapshot)
	if !ok || s == nil || s.owner != h.applicationFilter {
		return dnscapture.PacketSelectedContribution{}, errDNSSelectionScope
	}
	n, err := h.DNSOriginalOwnersBudget(snapshot, len(owners), limit)
	if err != nil {
		return dnscapture.PacketSelectedContribution{}, err
	}
	// Validate every borrowed proof before constructing retained output evidence.
	for _, owner := range owners {
		if owner == nil {
			continue
		}
		p, ok := owner.(*dnsMessageProof)
		if !ok || p == nil || p.owner != s.owner {
			return dnscapture.PacketSelectedContribution{}, errDNSSelectionScope
		}
	}
	af := s.owner
	selection := httpPacketSelection{direct: make(capturepolicy.FilterSelectionProof, len(s.direct)), owners: make([]capturepolicy.FilterSelectionProof, len(owners)), unfiltered: s.unfiltered}
	for _, c := range s.direct {
		selection.direct[strings.Clone(c.id)] = c.lifetime
	}
	for i, owner := range owners {
		if owner == nil {
			continue
		}
		p := owner.(*dnsMessageProof)
		proof := make(capturepolicy.FilterSelectionProof)
		for _, c := range s.candidates {
			if token, present := p.tokens[c.id]; present && token == c.lifetime {
				proof[strings.Clone(c.id)] = token
			}
		}
		if token, present := p.tokens[unfilteredSelection]; present && token == s.unfiltered && token != ([32]byte{}) {
			proof[unfilteredSelection] = token
		}
		selection.owners[i] = proof
	}
	if matched, _, _ := af.currentHTTPPacketSelection(selection); !matched {
		return dnscapture.PacketSelectedContribution{}, nil
	}
	return dnscapture.PacketSelectedContribution{Bytes: n, ForwardRetained: func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
		err := h.forwardRetainedPacket(info, metadata, func(e *pipeline.PacketEnvelope) bool {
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
		}, release)
		if errors.Is(err, forwarding.ErrCaptureProvenance) {
			return errors.Join(dnscapture.ErrPacketSelectionRejected, err)
		}
		if err == nil && h.statsCollector != nil {
			h.statsCollector.IncrementMatched()
		}
		return err
	}}, nil
}

func (h *Hunter) RecordDNSLoss(_ string, packets uint64) {
	if h.statsCollector != nil {
		h.statsCollector.IncrementAnalysisLoss(1)
		h.statsCollector.IncrementQueueLoss(packets)
	}
}

var _ dnscapture.PacketSelectionProvider = (*Hunter)(nil)
