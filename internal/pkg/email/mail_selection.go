//go:build hunter || all

package email

import (
	"fmt"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// MailSelectionSnapshot is immutable process-local selecting evidence. Bytes
// accounts its owned logical representation. Intersect is a pure bounded
// operation: it must neither consult mutable policy nor retain its arguments.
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

// Forward must carry the supplied local predicate guard through both producer
// acceptance and sealing. A nil Forward represents an ordinary non-match.
type MailSelectedContribution struct {
	Forward func(capture.PacketInfo, *data.PacketMetadata, func() bool) error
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
