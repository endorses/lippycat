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
	return m.RecordPreparedPacketReceipt(ctx, id, contract, nil)
}

// RecordPreparedPacketReceipt couples finite replay preparation and relay
// contact to the same current registration. The callback must not perform I/O
// or reenter the downstream manager.
func (m *Manager) RecordPreparedPacketReceipt(ctx context.Context, id string, contract *PacketStreamContract, prepare func() error) error {
	return m.WithPacketStreamRegistration(ctx, id, contract, func() error {
		if prepare != nil {
			if err := prepare(); err != nil {
				return err
			}
		}
		contract.processor.LastSeen = time.Now()
		return nil
	})
}
