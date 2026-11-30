package hunter

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrPacketStreamRegistration means the captured packet registration no longer
// owns the source. A registration failure supplies no signed denial authority.
var ErrPacketStreamRegistration = errors.New("raw authentication requires the current packet registration")

// WithPacketStreamRegistration keeps a captured packet-mode registration current
// throughout local authentication or custody admission. The callback must not call manager
// methods or perform network I/O while the registration is pinned.
func (m *Manager) WithPacketStreamRegistration(ctx context.Context, id string, contract *PacketStreamContract, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if contract == nil || contract.hunter == nil || contract.hunter.streamRegistration == nil || contract.hunter.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return ErrPacketStreamRegistration
	}
	return m.withStreamRegistration(ctx, id, contract.hunter, ErrPacketStreamRegistration, fn)
}

// RecordPreparedPacketReceipt commits local preparation and receipt to one
// registration. Publication releases the map lock while draining this hunter's
// admission lock, so the receipt can acquire the map lock inside the pin.
// After preparation commits, its receipt is part of that accepted input even
// if the client cancels. The callback must not reenter registration or do I/O.
func (m *Manager) RecordPreparedPacketReceipt(ctx context.Context, id string, contract *PacketStreamContract, count uint64, prepare func() error) error {
	return m.WithPacketStreamRegistration(ctx, id, contract, func() error {
		if err := prepare(); err != nil {
			return err
		}
		return m.RecordPacketReceipt(context.WithoutCancel(ctx), id, contract, count)
	})
}

// Retired wakes an idle stream when its negotiated packet registration ends.
// Legacy packet streams use the original blocking receive behavior.
func (c *PacketStreamContract) Retired() <-chan struct{} {
	if c == nil || c.hunter == nil || c.hunter.streamRegistration == nil || len(c.hunter.streamRegistration.packetGeneration) == 0 {
		return nil
	}
	return c.hunter.streamRegistration.retired
}

// PinPacketOpen authenticates a network stream against the exact registration
// returned to the receiver. Standalone destination authentication has its own RPC.
func (m *Manager) PinPacketOpen(ctx context.Context, id string, peerLeaf []byte) (*PacketStreamContract, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	h := m.hunters[id]
	if h == nil || h.streamRegistration == nil || h.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return nil, streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream requires a current packet-mode hunter registration")
	}
	if err := streamregistration.Packet.ValidatePeer(ctx, h.streamRegistration.packetGeneration, h.lossReportPeerFingerprint, peerLeaf); err != nil {
		return nil, err
	}
	// The physical file profile always pins the registered certificate,
	// including when the peer has no separate packet-stream generation.
	if h.FragmentOriginalsVersion != 0 && subtle.ConstantTimeCompare(h.lossReportPeerFingerprint, peerLeaf) != 1 {
		return nil, status.Error(codes.PermissionDenied, "physical fragment stream peer differs from registered peer")
	}
	return &PacketStreamContract{hunter: h}, nil
}
