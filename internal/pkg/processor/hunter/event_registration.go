package hunter

import (
	"context"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// One owner per event-mode registration, including legacy peers with no generation.
type eventRegistration struct {
	admission  sync.RWMutex
	generation []byte
}

// drainEventAdmissionsLocked requires publicationMu and mu. Publication keeps the
// record stable while unrelated manager reads and writes continue. With mu held
// again, any new admission must wait to check ownership until publication finishes.
func (m *Manager) drainEventAdmissionsLocked(h *ConnectedHunter) {
	if h == nil || h.eventRegistration == nil {
		return
	}
	m.mu.Unlock()
	h.eventRegistration.admission.Lock()
	m.mu.Lock()
	h.eventRegistration.admission.Unlock()
}

// PinEventRegistration validates an Open against the current hunter and returns
// a guard for subsequent local admission. Callbacks must not mutate registrations
// or perform network I/O. The manager's map lock is released before invoking them.
func (m *Manager) PinEventRegistration(ctx context.Context, id string, validate func(ForwardingContract) error) (func(context.Context, func() error) error, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if validate == nil {
		return nil, status.Error(codes.Internal, "event registration validator missing")
	}
	m.mu.RLock()
	h := m.hunters[id]
	if h == nil || h.eventRegistration == nil {
		m.mu.RUnlock()
		return nil, eventregistration.Unavailable(ctx)
	}
	owner := h.eventRegistration
	contract := ForwardingContract{
		Mode:                      h.ForwardingMode,
		EventAPIMajor:             h.EventAPIMajor,
		EventKinds:                append([]int32(nil), h.EventKinds...),
		SemanticProfileRevision:   h.SemanticProfileRevision,
		LossReportPeerFingerprint: append([]byte(nil), h.lossReportPeerFingerprint...),
		EventStreamGeneration:     append([]byte(nil), owner.generation...),
	}
	m.mu.RUnlock()

	withOwner := func(ctx context.Context, admit func() error) error {
		if admit == nil {
			return status.Error(codes.Internal, "event admission callback missing")
		}
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		owner.admission.RLock()
		defer owner.admission.RUnlock()
		m.mu.RLock()
		h := m.hunters[id]
		current := h != nil && h.eventRegistration == owner
		m.mu.RUnlock()
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if !current {
			return status.Error(codes.Aborted, "event producer registration retired")
		}
		return admit()
	}
	if err := withOwner(ctx, func() error { return validate(contract) }); err != nil {
		return nil, err
	}
	return withOwner, nil
}
