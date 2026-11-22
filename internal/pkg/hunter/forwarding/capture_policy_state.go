//go:build hunter || all

package forwarding

import (
	"context"
	"crypto/sha256"
	"sync"
)

// CapturePolicyState belongs to the capture run, independently of packet-stream
// owners. It preserves parser provenance across a transport-only replacement.
// The zero value is ready to use. It grants no capture or selection authority.
type CapturePolicyState struct {
	mu         sync.Mutex
	policy     [sha256.Size]byte
	generation uint64
	owner      *capturePolicyOwner
	users      uint64
	idle       chan struct{}
}

// Nonzero storage makes independently allocated producer tokens distinct.
type capturePolicyOwner struct{ token byte }

// bind joins admitted mutations before replacing their producer. Waiting never
// holds a manager/state lock and remains bounded by the caller's setup context.
func (s *CapturePolicyState) bind(ctx context.Context, owner *capturePolicyOwner, encoded []byte) (uint64, error) {
	policy := sha256.Sum256(encoded)
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		s.mu.Lock()
		if s.users == 0 {
			if err := ctx.Err(); err != nil {
				s.mu.Unlock()
				return 0, err
			}
			if s.generation == 0 || s.policy != policy {
				s.generation = captureGenerations.Add(1)
				s.policy = policy
			}
			s.owner = owner
			generation := s.generation
			s.mu.Unlock()
			return generation, nil
		}
		idle := s.idle
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-idle:
		}
	}
}

func (s *CapturePolicyState) borrow(owner *capturePolicyOwner) (func(), bool) {
	s.mu.Lock()
	if owner == nil || s.owner != owner {
		s.mu.Unlock()
		return nil, false
	}
	if s.users == 0 {
		s.idle = make(chan struct{})
	}
	s.users++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.users--
		if s.users == 0 {
			close(s.idle)
			s.idle = nil
		}
		s.mu.Unlock()
	}, true
}

// The caller holds a borrow through publication, so bind cannot replace the
// token between invalidation and the existing application callback.
func (s *CapturePolicyState) advance() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation = captureGenerations.Add(1)
	return s.generation
}

func (s *CapturePolicyState) published(encoded []byte) {
	s.mu.Lock()
	s.policy = sha256.Sum256(encoded)
	s.mu.Unlock()
}

func (m *Manager) borrowCaptureProducer() (func(), bool) {
	if m.config.CapturePolicyState == nil || m.config.ExternalProducer {
		return func() {}, true
	}
	return m.config.CapturePolicyState.borrow(m.capturePolicyOwner)
}
