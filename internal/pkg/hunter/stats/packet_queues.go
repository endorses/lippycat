//go:build hunter || all

package stats

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
)

// SetPacketQueueProvider installs the run owner's passive diagnostic sampler.
// Legacy collectors without it retain unavailable telemetry, never fake zeros.
func (c *Collector) SetPacketQueueProvider(provider func(*capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot) {
	c.packetQueueProvider.Store(provider)
}
func (c *Collector) PacketQueueSnapshot(observed *capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot {
	if p := c.packetQueueProvider.Load(); p != nil {
		if provider := p.(func(*capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot); provider != nil {
			return provider(observed)
		}
	}
	return nil
}

// HoldingRegistry observes this source run's actual active stage owners.
func (c *Collector) HoldingRegistry() *packetqueuetelemetry.HoldingRegistry {
	if c == nil {
		return nil
	}
	return c.holdings
}
