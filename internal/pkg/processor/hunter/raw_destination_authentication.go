package hunter

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
)

// ErrPacketStreamRegistration means the captured packet registration no longer
// owns the source. A registration failure supplies no signed denial authority.
var ErrPacketStreamRegistration = errors.New("raw authentication requires the current packet registration")

// WithPacketStreamRegistration keeps a captured packet-mode registration current
// throughout a local authentication decision. The callback must not call manager
// methods or perform network I/O while the registration is pinned.
func (m *Manager) WithPacketStreamRegistration(ctx context.Context, id string, contract *PacketStreamContract, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	registered := m.hunters[id]
	if contract == nil || registered == nil || registered != contract.hunter || registered.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	return fn()
}
