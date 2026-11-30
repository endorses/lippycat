package hunter

import (
	"context"
	"errors"
	"sync"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Stream ownership is private to a registration and never appears in public snapshots.
type streamRegistration struct {
	admission        sync.RWMutex
	packetGeneration []byte
	eventGeneration  []byte
	filterGeneration []byte
	retired          chan struct{}
}

// Publishing a replacement or removing a record wakes its versioned streams.
func (h *ConnectedHunter) retireStreamsLocked() {
	if h != nil && h.streamRegistration != nil && h.streamRegistration.retired != nil {
		close(h.streamRegistration.retired)
	}
}

// drainStreamAdmissionsLocked requires publicationMu and mu. Publication keeps the
// record stable while unrelated manager reads and writes continue. With mu held
// again, any new admission must wait to check ownership until publication finishes.
func (m *Manager) drainStreamAdmissionsLocked(h *ConnectedHunter) {
	if h == nil || h.streamRegistration == nil {
		return
	}
	m.mu.Unlock()
	h.streamRegistration.admission.Lock()
	m.mu.Lock()
	h.streamRegistration.admission.Unlock()
}

// withStreamRegistration holds this hunter's admission lock across a local commit.
// Publication and removal drain the same lock before changing the record.
func (m *Manager) withStreamRegistration(ctx context.Context, id string, h *ConnectedHunter, stale error, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.streamRegistration.admission.RLock()
	defer h.streamRegistration.admission.RUnlock()
	m.mu.RLock()
	current := m.hunters[id] == h
	m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !current {
		return stale
	}
	return fn()
}

// PinEventRegistration validates an Open against the current hunter and returns
// a guard for subsequent local admission. Callbacks must not mutate registrations
// or perform network I/O. The manager's map lock is released before invoking them.
func (m *Manager) PinEventRegistration(ctx context.Context, id string, validate func(ForwardingContract) error) (func(context.Context, func() error) error, <-chan struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if validate == nil {
		return nil, nil, status.Error(codes.Internal, "event registration validator missing")
	}
	m.mu.RLock()
	h := m.hunters[id]
	if h == nil || h.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_EVENTS || h.streamRegistration == nil {
		m.mu.RUnlock()
		return nil, nil, eventregistration.Unavailable(ctx)
	}
	owner := h.streamRegistration
	contract := ForwardingContract{
		Mode:                      h.ForwardingMode,
		EventAPIMajor:             h.EventAPIMajor,
		EventKinds:                append([]int32(nil), h.EventKinds...),
		SemanticProfileRevision:   h.SemanticProfileRevision,
		LossReportPeerFingerprint: append([]byte(nil), h.lossReportPeerFingerprint...),
		EventStreamGeneration:     append([]byte(nil), owner.eventGeneration...),
	}
	m.mu.RUnlock()

	retired := status.Error(codes.Aborted, "event producer registration retired")
	withOwner := func(ctx context.Context, admit func() error) error {
		if admit == nil {
			return status.Error(codes.Internal, "event admission callback missing")
		}
		err := m.withStreamRegistration(ctx, id, h, retired, admit)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return status.FromContextError(err).Err()
		}
		return err
	}
	if err := withOwner(ctx, func() error { return validate(contract) }); err != nil {
		return nil, nil, err
	}
	var done <-chan struct{}
	if len(owner.eventGeneration) != 0 {
		done = owner.retired
	}
	return withOwner, done, nil
}
