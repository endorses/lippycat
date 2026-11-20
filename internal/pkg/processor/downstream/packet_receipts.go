package downstream

import (
	"context"
	"time"
)

// RecordPacketReceipt records accepted network contact from the immediate relay
// pinned by contract. It grants no freshness or packet count to a capture origin.
// Empty batches, accepted duplicate custody and loss controls are contact too;
// local replay and queued processing must not invoke this transport boundary.
func (m *Manager) RecordPacketReceipt(ctx context.Context, id string, contract *PacketStreamContract) error {
	return m.WithPacketStreamRegistration(ctx, id, contract, func() error {
		contract.processor.LastSeen = time.Now()
		return nil
	})
}
