package hunter

import (
	"context"
	"crypto/subtle"

	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var ErrFilterSubscriptionRetired = status.Error(codes.Aborted, "filter subscription registration is no longer current")

// Called under the registry write lock only when publishing a replacement or
// removing a registration. Idle versioned streams wake without another update.
func (h *ConnectedHunter) retireFilterSubscription() {
	if h != nil && h.streamRegistration != nil && h.streamRegistration.filterRetired != nil {
		close(h.streamRegistration.filterRetired)
	}
}

// FilterSubscription binds channel installation and distribution outcomes to the
// registration that authorized the subscription. A nil hunter is a legacy
// subscription requested before registration and may never update hunter counters.
type FilterSubscription struct {
	ctx     context.Context
	manager *Manager
	id      string
	hunter  *ConnectedHunter
	retired <-chan struct{}
}

func (s *FilterSubscription) Retired() <-chan struct{} { return s.retired }

func (s *FilterSubscription) currentLocked() bool {
	return s.manager.hunters[s.id] == s.hunter
}

// Check checks registration ownership before a network send. A send already
// admitted may finish after retirement, without holding any registry lock.
func (s *FilterSubscription) Check() error {
	s.manager.mu.RLock()
	defer s.manager.mu.RUnlock()
	if !s.currentLocked() {
		return ErrFilterSubscriptionRetired
	}
	return nil
}

// Install rechecks the registration after reading the filter snapshot. Its
// callback must only swap channels, without registry calls or network I/O.
func (s *FilterSubscription) Install(install func()) error {
	s.manager.mu.RLock()
	defer s.manager.mu.RUnlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !s.currentLocked() {
		return ErrFilterSubscriptionRetired
	}
	install()
	return nil
}

// RecordDelivery returns false when a pending enqueue or timeout no longer
// belongs to an active subscription. Only a current registered hunter has counters.
func (s *FilterSubscription) RecordDelivery(failed bool) bool {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	if s.ctx.Err() != nil || !s.currentLocked() {
		return false
	}
	if s.hunter != nil {
		s.hunter.recordFilterFailure(failed)
	}
	return true
}

// PinFilterSubscription validates the request before reading the policy snapshot.
func (m *Manager) PinFilterSubscription(ctx context.Context, id string, generation, peerFingerprint []byte) (*FilterSubscription, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := m.hunters[id]
	subscription := &FilterSubscription{ctx: ctx, manager: m, id: id, hunter: h}
	var expected []byte
	if h != nil && h.streamRegistration != nil {
		expected = h.streamRegistration.filterGeneration
		subscription.retired = h.streamRegistration.filterRetired
	}
	if err := filterregistration.ValidateRequest(generation, expected); err != nil {
		return nil, err
	}
	if len(expected) > 0 && len(h.lossReportPeerFingerprint) > 0 && subtle.ConstantTimeCompare(peerFingerprint, h.lossReportPeerFingerprint) != 1 {
		return nil, status.Error(codes.PermissionDenied, "filter subscription peer differs from registered peer")
	}
	return subscription, nil
}
