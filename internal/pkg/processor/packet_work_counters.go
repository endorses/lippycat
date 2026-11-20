//go:build processor || tap || all

package processor

import (
	"crypto/rand"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// packetWorkCounters belongs to a Processor, rather than an upstream route or
// stream. The barrier publishes the counts and their sticky overflow markers as
// one observation. These are processing/send work, not receipt or custody counts.
type packetWorkCounters struct {
	mu                                     sync.RWMutex
	epoch                                  string
	processed, handedOff                   *atomic.Uint64
	processedSaturated, handedOffSaturated atomic.Bool
}

func newPacketWorkCounters(processed, handedOff *atomic.Uint64) *packetWorkCounters {
	return &packetWorkCounters{epoch: rand.Text(), processed: processed, handedOff: handedOff}
}

func (p *Processor) recordProcessedPacketProducts(count uint64) {
	if p.packetWork == nil {
		// Minimal legacy processors have no qualified lifetime, but must not wrap.
		counterutil.AddWithMarker(&p.packetsReceived, count, func() {})
		return
	}
	p.packetWork.mu.Lock()
	defer p.packetWork.mu.Unlock()
	counterutil.Add(p.packetWork.processed, count, &p.packetWork.processedSaturated)
}

func (p *Processor) recordUpstreamPacketHandoff(count uint64) {
	if p.packetWork == nil {
		counterutil.AddWithMarker(&p.packetsForwarded, count, func() {})
		return
	}
	p.packetWork.mu.Lock()
	defer p.packetWork.mu.Unlock()
	counterutil.Add(p.packetWork.handedOff, count, &p.packetWork.handedOffSaturated)
}

// packetWorkSnapshot is detached and never creates a lifetime on a status read.
func (p *Processor) packetWorkSnapshot() *management.PacketWorkCounters {
	if p.packetWork == nil {
		return nil
	}
	w := p.packetWork
	w.mu.RLock()
	defer w.mu.RUnlock()
	return &management.PacketWorkCounters{
		Version: 1, CounterEpoch: w.epoch,
		ProcessedPacketProducts:         w.processed.Load(),
		UpstreamHandedOffPacketProducts: w.handedOff.Load(),
		ProcessedSaturated:              w.processedSaturated.Load(),
		UpstreamHandedOffSaturated:      w.handedOffSaturated.Load(),
	}
}
