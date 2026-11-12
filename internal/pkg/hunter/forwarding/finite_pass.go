//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
)

// FreezeFinitePass fences delayed capture callbacks after the caller has joined
// capture/protocol production and settled delivery. It does not renew policy,
// alter pacing, cancel the sender, or discard retained custody. External raw
// producers own their capture join independently of ForwardPackets' placeholder.
func (m *Manager) FreezeFinitePass(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.initErr != nil {
		return m.initErr
	}
	if !m.config.ExternalProducer {
		select {
		case <-m.productionDone:
		default:
			return errors.New("finite packet production has not joined")
		}
	}
	m.processingMu.Lock()
	m.batchMu.Lock()
	m.batchClosed = true
	m.batchMu.Unlock()
	m.processingMu.Unlock()
	// Never join sealing while holding the processing boundary: detached batch
	// release hooks may need that boundary to finish.
	m.sealMu.Lock()
	defer m.sealMu.Unlock()
	m.batchMu.Lock()
	pending := len(m.currentBatch)
	m.batchMu.Unlock()
	if pending != 0 {
		return errors.New("finite packet producer still has unsealed products")
	}
	return ctx.Err()
}
