//go:build hunter || all

package connection

import (
	"context"
	"time"
)

// WithPacketRetirementSeal orders a durable producer seal against actual
// registration admission. Payload-only retries never acquire this gate. Once
// the seal is committed, an already-ready run cannot renew its registration.
func (m *Manager) WithPacketRetirementSeal(ctx context.Context, seal func() error) error {
	if err := m.lockRegistrationAdmission(ctx); err != nil {
		return err
	}
	defer m.registrationAdmissionMu.Unlock()
	return seal()
}

func (m *Manager) lockRegistrationAdmission(ctx context.Context) error {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.registrationAdmissionMu.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
