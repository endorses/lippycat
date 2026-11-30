package downstream

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
)

// PacketStreamContract pins the exact packet-mode registration of a relay.
// Re-registration can reuse its record, so both record and generation are needed.
type PacketStreamContract struct {
	processor  *ProcessorInfo
	generation uint64
}

// ErrPacketStreamRegistration means the relay registration was removed, replaced
// or is not packet mode. It does not authorize a signed origin denial.
var ErrPacketStreamRegistration = errors.New("raw authentication requires the current relay packet registration")

// AdmitPacketStream captures the current packet-mode relay registration.
func (m *Manager) AdmitPacketStream(id string) (*PacketStreamContract, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	registered := m.downstreams[id]
	if registered == nil {
		return nil, false
	}
	registered.mu.Lock()
	defer registered.mu.Unlock()
	if registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return nil, false
	}
	return &PacketStreamContract{processor: registered, generation: registered.PacketGeneration}, true
}

// WithPacketStreamRegistration pins a captured relay registration through a local
// authentication decision. The callback must not call manager or record methods
// or perform network I/O while these locks are held.
func (m *Manager) WithPacketStreamRegistration(ctx context.Context, id string, contract *PacketStreamContract, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	registered := m.downstreams[id]
	if contract == nil || registered == nil || registered != contract.processor {
		return ErrPacketStreamRegistration
	}
	registered.mu.Lock()
	defer registered.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if registered.PacketGeneration != contract.generation || registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	return fn()
}

// WithPacketCustodyRegistration holds only the relay record during local storage
// work. The callback cannot access manager-protected fields or perform network I/O.
func (m *Manager) WithPacketCustodyRegistration(ctx context.Context, id string, contract *PacketStreamContract, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if contract == nil {
		return ErrPacketStreamRegistration
	}
	registered := m.lockRegisteredRelay(id)
	if registered != nil {
		defer registered.mu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if registered == nil || registered != contract.processor || registered.PacketGeneration != contract.generation || registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	return fn()
}
