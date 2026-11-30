package downstream

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// PacketStreamContract pins the exact packet-mode registration of a relay.
// Re-registration can reuse its record, so both record and generation are needed.
type PacketStreamContract struct {
	processor  *ProcessorInfo
	generation uint64
	retired    <-chan struct{}
}

// Retired is nil for legacy packet streams. The channel belongs to the pinned
// registration even if a later registration reuses the same processor record.
func (c *PacketStreamContract) Retired() <-chan struct{} { return c.retired }

func (p *ProcessorInfo) setPacketStreamGenerationLocked(generation []byte) {
	if p.packetStreamRetired != nil {
		close(p.packetStreamRetired)
		p.packetStreamRetired = nil
	}
	p.packetStreamGeneration = append([]byte(nil), generation...)
	if len(generation) != 0 {
		p.packetStreamRetired = make(chan struct{})
	}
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

// PinPacketOpen takes the registration identity and profile under the same
// record lock. The returned profile never contains the credential or peer leaf.
func (m *Manager) PinPacketOpen(ctx context.Context, id string, peerLeaf []byte) (*PacketStreamContract, ForwardingContract, error) {
	relay := m.lockRegisteredRelay(id)
	if relay != nil {
		defer relay.mu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return nil, ForwardingContract{}, status.FromContextError(err).Err()
	}
	if relay == nil || relay.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return nil, ForwardingContract{}, streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "relay requires a current packet-mode registration")
	}
	if err := streamregistration.Packet.ValidatePeer(ctx, relay.packetStreamGeneration, relay.lossReportPeerFingerprint, peerLeaf); err != nil {
		return nil, ForwardingContract{}, err
	}
	return &PacketStreamContract{processor: relay, generation: relay.PacketGeneration, retired: relay.packetStreamRetired}, relay.forwardingContractLocked(), nil
}
