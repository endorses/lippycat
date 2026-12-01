//go:build hunter || tap || all

package email

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// MailSelectionSnapshot is immutable process-local selecting evidence. Bytes
// accounts its owned logical representation. Intersect is a pure bounded
// operation: it must neither consult mutable policy nor retain its arguments.
// Its result must fit within the smaller input's Bytes representation, allowing
// owners to reserve an intersection budget before allocation without reserving
// an entire configured session envelope.
type MailSelectionSnapshot interface {
	Bytes() int
	Intersect(MailSelectionSnapshot, int) (MailSelectionSnapshot, error)
}

// MailSelectionProvider freezes policy before raw retention and selects typed
// completed metadata against that evidence. The common snapshot contains only
// predicate lifetimes present throughout the retained contributions.
type MailSelectionProvider interface {
	SnapshotMailSelection(capture.PacketInfo, int) (MailSelectionSnapshot, error)
	SelectMailContribution(MailSelectionSnapshot, MailSelectionSnapshot, *types.EmailMetadata) (MailSelectedContribution, error)
}

// SMTPCompletionObserver admits a completed native message using the immutable
// policy common to its physical contributors. It cannot authorize raw bytes.
type SMTPCompletionObserver interface {
	ObservesSMTPCompletions() bool
	ObserveSMTPCompletion(MailSelectionSnapshot, SMTPCompletion)
}

// MailSnapshotSelectionBudgetProvider preflights snapshot allocation without
// allocating or retaining packet/policy state. A later policy update may cause
// SnapshotMailSelection to refuse the reserved bound; it must never exceed it.
// Providers without this capability receive a conservative available envelope.
type MailSnapshotSelectionBudgetProvider interface {
	MailSnapshotSelectionBudget(capture.PacketInfo, int) (int, error)
}

// MailOriginalSelectionProvider selects an independent original without
// borrowing fields from a completed SMTP transaction. The handler permits this
// path only when no local positive content selector requires unavailable fields.
type MailOriginalSelectionProvider interface {
	SelectMailOriginal(MailSelectionSnapshot) (MailSelectedContribution, error)
}

// MailOwnerSelection contains the immutable predicate lifetimes common to every
// original contributing to one completed transaction and its completed facts.
// Callers retain both inputs until selection returns; providers do not mutate or
// retain them.
type MailOwnerSelection struct {
	Common   MailSelectionSnapshot
	Metadata *types.EmailMetadata
}

// MailGroupedSelectionProvider selects a whole original against all applicable
// owners. limit bounds the owned logical proof and forwarding closure before
// allocation. Independent packet selection never bypasses local owner filters.
type MailGroupedSelectionProvider interface {
	SelectMailOriginalOwners(MailSelectionSnapshot, []MailOwnerSelection, int) (MailSelectedContribution, error)
}

// MailGroupedSelectionBudgetProvider calculates a no-allocation upper bound
// from immutable captured packet evidence. Each owner proof is a subset of the
// packet candidates. The caller reserves the returned bytes before selection.
type MailGroupedSelectionBudgetProvider interface {
	MailOriginalOwnersBudget(MailSelectionSnapshot, int) (int, error)
}

// Forward must carry the supplied local predicate guard through both producer
// acceptance and sealing. A nil Forward represents an ordinary non-match.
type MailSelectedContribution struct {
	// Bytes is the logical retained proof/closure charge, excluding caller inputs.
	Bytes   int
	Forward func(capture.PacketInfo, *data.PacketMetadata, func() bool) error
	// ForwardRetained transfers release to producer custody. The producer invokes
	// it exactly once after rejection, sealing or discard, outside its batching
	// lock. Release must not reenter capture-policy mutation.
	ForwardRetained func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
	// ForwardDetached is only for the ordered publication owner after it has
	// released native locks. Inputs remain retained for the entire call.
	ForwardDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
}

type mailLocalFilterLifetime struct{ marker byte }
type mailLocalSelection struct {
	lifetime *mailLocalFilterLifetime
	remote   MailSelectionSnapshot
}

const mailLocalSelectionBytes = int(unsafe.Sizeof(mailLocalSelection{}))

func (s *mailLocalSelection) Bytes() int {
	n := mailLocalSelectionBytes
	if s.remote != nil {
		n += s.remote.Bytes()
	}
	return n
}
func (s *mailLocalSelection) Intersect(other MailSelectionSnapshot, limit int) (MailSelectionSnapshot, error) {
	next, ok := other.(*mailLocalSelection)
	if !ok || limit < mailLocalSelectionBytes {
		return nil, fmt.Errorf("invalid or oversized local mail selection")
	}
	result := &mailLocalSelection{lifetime: s.lifetime}
	if result.lifetime != next.lifetime {
		result.lifetime = nil
	}
	if (s.remote == nil) != (next.remote == nil) {
		return nil, fmt.Errorf("mail selection provider changed")
	}
	if s.remote != nil {
		remote, err := s.remote.Intersect(next.remote, limit-mailLocalSelectionBytes)
		if err != nil {
			return nil, err
		}
		if remote == nil || remote.Bytes() < 0 || remote.Bytes() > limit-mailLocalSelectionBytes {
			return nil, fmt.Errorf("oversized common mail selection")
		}
		result.remote = remote
	}
	return result, nil
}

var (
	errMailLocalSnapshotBudget  = errors.New("local mail selection exceeds limit")
	errMailRemoteSnapshotBudget = errors.New("invalid remote mail snapshot budget")
)

func (h *EmailHunterHandler) MailSnapshotSelectionBudget(info capture.PacketInfo, limit int) (int, error) {
	if limit < mailLocalSelectionBytes {
		return 0, errMailLocalSnapshotBudget
	}
	if h.selectionProvider == nil {
		return mailLocalSelectionBytes, nil
	}
	remaining := limit - mailLocalSelectionBytes
	if provider, ok := h.selectionProvider.(MailSnapshotSelectionBudgetProvider); ok {
		remote, err := provider.MailSnapshotSelectionBudget(info, remaining)
		if err != nil || remote < 0 || remote > remaining {
			return 0, errMailRemoteSnapshotBudget
		}
		return mailLocalSelectionBytes + remote, nil
	}
	return limit, nil
}

func (h *EmailHunterHandler) SnapshotMailSelection(info capture.PacketInfo, limit int) (MailSelectionSnapshot, error) {
	if limit < mailLocalSelectionBytes {
		return nil, fmt.Errorf("local mail selection exceeds limit")
	}
	h.filterMu.RLock()
	token := h.filterLifetime
	h.filterMu.RUnlock()
	result := &mailLocalSelection{lifetime: token}
	if h.selectionProvider != nil {
		remote, err := h.selectionProvider.SnapshotMailSelection(info, limit-mailLocalSelectionBytes)
		if err != nil {
			return nil, err
		}
		if remote == nil || remote.Bytes() < 0 || remote.Bytes() > limit-mailLocalSelectionBytes {
			return nil, fmt.Errorf("oversized mail selection")
		}
		result.remote = remote
	}
	return result, nil
}
func (h *EmailHunterHandler) SelectMailContribution(snapshot, common MailSelectionSnapshot, m *types.EmailMetadata) (MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailLocalSelection)
	shared, valid := common.(*mailLocalSelection)
	if !ok || !valid {
		return MailSelectedContribution{}, fmt.Errorf("invalid mail contribution selection")
	}
	if shared.lifetime == nil || packet.lifetime != shared.lifetime {
		return MailSelectedContribution{}, nil
	}
	h.filterMu.RLock()
	current := h.filterLifetime == shared.lifetime
	h.filterMu.RUnlock()
	if !current {
		return MailSelectedContribution{}, nil
	}
	if h.selectionProvider == nil {
		return MailSelectedContribution{}, nil
	}
	return h.selectionProvider.SelectMailContribution(packet.remote, shared.remote, m)
}

func (h *EmailHunterHandler) SelectMailOriginal(snapshot MailSelectionSnapshot) (MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailLocalSelection)
	if !ok || packet.lifetime == nil {
		return MailSelectedContribution{}, fmt.Errorf("invalid independent mail original selection")
	}
	h.filterMu.RLock()
	allowed := h.filterLifetime == packet.lifetime && (h.contentFilter == nil || !h.contentFilter.HasFilters())
	h.filterMu.RUnlock()
	if !allowed {
		return MailSelectedContribution{}, nil
	}
	provider, ok := h.selectionProvider.(MailOriginalSelectionProvider)
	if !ok {
		return MailSelectedContribution{}, nil
	}
	return provider.SelectMailOriginal(packet.remote)
}

// SelectMailOriginalOwners applies the mandatory local conjunction before
// constructing remote evidence. The caller supplies a lifetime guard to Forward
// and keeps it valid until producer sealing, as on the one-owner path.
func (h *EmailHunterHandler) SelectMailOriginalOwners(snapshot MailSelectionSnapshot, owners []MailOwnerSelection, limit int) (MailSelectedContribution, error) {
	packet, ok := snapshot.(*mailLocalSelection)
	if !ok || packet == nil || packet.lifetime == nil || limit < 0 {
		return MailSelectedContribution{}, fmt.Errorf("invalid grouped mail original selection")
	}
	h.filterMu.RLock()
	allowed := h.filterLifetime == packet.lifetime
	positive := h.contentFilter != nil && h.contentFilter.HasFilters()
	if len(owners) == 0 && positive {
		allowed = false
	}
	for _, owner := range owners {
		common, valid := owner.Common.(*mailLocalSelection)
		if !valid || common == nil || common.lifetime != packet.lifetime || owner.Metadata == nil {
			allowed = false
			break
		}
		if positive && !h.contentFilter.Match(owner.Metadata) {
			allowed = false
			break
		}
	}
	h.filterMu.RUnlock()
	if !allowed {
		return MailSelectedContribution{}, nil
	}
	provider, ok := h.selectionProvider.(MailGroupedSelectionProvider)
	if !ok {
		return MailSelectedContribution{}, nil
	}
	// This temporary adapter has no retained references after selection. Bound
	// it before allocation using the same supplied envelope as the remote proof.
	ownerBytes := int(unsafe.Sizeof(MailOwnerSelection{}))
	if len(owners) > limit/ownerBytes {
		return MailSelectedContribution{}, fmt.Errorf("grouped mail owner adapter exceeds limit")
	}
	remote := make([]MailOwnerSelection, len(owners))
	for i, owner := range owners {
		remote[i] = MailOwnerSelection{Common: owner.Common.(*mailLocalSelection).remote, Metadata: owner.Metadata}
	}
	remaining := limit - len(remote)*ownerBytes
	selected, err := provider.SelectMailOriginalOwners(packet.remote, remote, remaining)
	if err != nil {
		return MailSelectedContribution{}, err
	}
	if selected.Bytes < 0 || selected.Bytes > remaining {
		return MailSelectedContribution{}, fmt.Errorf("oversized grouped mail proof")
	}
	return selected, nil
}

var _ MailGroupedSelectionProvider = (*EmailHunterHandler)(nil)

// MailOriginalOwnersBudget includes the temporary remote-owner adapter and a
// retained proof bound. It never allocates an unwrapped owner slice before the
// caller has obtained its reservation.
func (h *EmailHunterHandler) MailOriginalOwnersBudget(snapshot MailSelectionSnapshot, owners []MailOwnerSelection) (int, error) {
	packet, ok := snapshot.(*mailLocalSelection)
	if !ok || packet == nil || packet.lifetime == nil {
		return 0, fmt.Errorf("invalid grouped mail budget snapshot")
	}
	for _, owner := range owners {
		common, valid := owner.Common.(*mailLocalSelection)
		if !valid || common == nil || common.lifetime == nil || common.lifetime != packet.lifetime || owner.Metadata == nil {
			return 0, fmt.Errorf("invalid grouped mail budget owner")
		}
	}
	provider, ok := h.selectionProvider.(MailGroupedSelectionBudgetProvider)
	if !ok {
		return 0, fmt.Errorf("mail selection provider has no grouped budget")
	}
	budget, err := provider.MailOriginalOwnersBudget(packet.remote, len(owners))
	if err != nil {
		return 0, err
	}
	max := int(^uint(0) >> 1)
	ownerBytes := int(unsafe.Sizeof(MailOwnerSelection{}))
	if budget < 0 || len(owners) > (max-budget)/ownerBytes {
		return 0, fmt.Errorf("grouped mail adapter budget overflow")
	}
	return budget + len(owners)*ownerBytes, nil
}

// MailIndependentSnapshot makes a policy-free, bounded copy containing only
// original packet evidence. No message candidates or metadata may be inherited.
// Size is allocation-free; Copy must fit that size and retain no caller input.
type MailIndependentSnapshot interface {
	IndependentSnapshotSize() int
	IndependentSnapshot(int) (MailSelectionSnapshot, error)
}

func (s *mailLocalSelection) IndependentSnapshotSize() int {
	if s == nil {
		return -1
	}
	size := mailLocalSelectionBytes
	if s.remote != nil {
		independent, ok := s.remote.(MailIndependentSnapshot)
		if !ok {
			return -1
		}
		remote := independent.IndependentSnapshotSize()
		if remote < 0 || remote > int(^uint(0)>>1)-size {
			return -1
		}
		size += remote
	}
	return size
}
func (s *mailLocalSelection) IndependentSnapshot(limit int) (MailSelectionSnapshot, error) {
	size := s.IndependentSnapshotSize()
	if size < 0 || size > limit {
		return nil, fmt.Errorf("independent mail snapshot exceeds limit")
	}
	result := &mailLocalSelection{lifetime: s.lifetime}
	if s.remote != nil {
		remote, err := s.remote.(MailIndependentSnapshot).IndependentSnapshot(limit - mailLocalSelectionBytes)
		if err != nil {
			return nil, err
		}
		result.remote = remote
	}
	return result, nil
}
