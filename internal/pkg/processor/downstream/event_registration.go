package downstream

import (
	"context"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// PinEventRegistration binds stream admission to the relay record and its current
// registration. The callbacks must not reenter the manager or perform network I/O.
func (m *Manager) PinEventRegistration(ctx context.Context, id string, validate func(ForwardingContract) error) (func(context.Context, func() error) error, <-chan struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if validate == nil {
		return nil, nil, status.Error(codes.Internal, "missing relay event registration validation")
	}
	relay := m.lockRegisteredRelay(id)
	if relay == nil {
		return nil, nil, eventregistration.Unavailable(ctx)
	}
	defer relay.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if relay.ForwardingMode != management.ForwardingMode_FORWARDING_MODE_EVENTS {
		return nil, nil, eventregistration.Unavailable(ctx)
	}
	contract := relay.forwardingContractLocked()
	contract.LossReportPeerFingerprint = append([]byte(nil), relay.lossReportPeerFingerprint...)
	contract.EventStreamGeneration = append([]byte(nil), relay.eventStreamGeneration...)
	if err := validate(contract); err != nil {
		return nil, nil, err
	}
	var done <-chan struct{}
	if len(relay.eventStreamGeneration) != 0 {
		done = relay.streamRetired
	}
	generation := relay.PacketGeneration
	return func(ctx context.Context, admit func() error) error {
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if admit == nil {
			return status.Error(codes.Internal, "missing relay event admission")
		}
		current := m.lockRegisteredRelay(id)
		if current != nil {
			defer current.mu.Unlock()
		}
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if current != relay || current.PacketGeneration != generation {
			return status.Error(codes.Aborted, "relay event registration was replaced or removed")
		}
		return admit()
	}, done, nil
}

// Registration replacement and every removal take the record lock under m.mu.
// Acquire it before releasing the lookup lock so local admission holds only
// the relay whose identity it uses through the commit.
func (m *Manager) lockRegisteredRelay(id string) *ProcessorInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	relay := m.downstreams[id]
	if relay != nil {
		relay.mu.Lock()
	}
	return relay
}
