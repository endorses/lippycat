//go:build hunter || all

package forwarding

import "github.com/endorses/lippycat/internal/pkg/pipeline"

// Called under batchMu at the actual slice mutation; the diagnostic lock never
// calls back into batching or custody. No envelopes are retained by telemetry.
func (m *Manager) observeStaging() {
	capacity, one := uint64(cap(m.currentBatch)), uint64(1)
	batches := uint64(0)
	if len(m.currentBatch) > 0 {
		batches = 1
	}
	m.stagingHolding.Set(uint64(len(m.currentBatch)), batches, &capacity, &one)
}
func (m *Manager) observeSender(batch *pipeline.PacketBatch) {
	one := uint64(1)
	products, batches := uint64(0), uint64(0)
	if batch != nil {
		products, batches = uint64(len(batch.Packets)), 1
	}
	m.senderHolding.Set(products, batches, nil, &one)
}
