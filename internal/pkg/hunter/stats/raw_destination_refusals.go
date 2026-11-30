//go:build hunter || all

package stats

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// EnableRawDestinationRefusalCounters publishes the diagnostic for a configured
// reliable raw owner. Repeated calls preserve the source lifetime.
func (c *Collector) EnableRawDestinationRefusalCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.rawDestinationRefusedKnown = true
}

// RecordRawDestinationRefusedPacketProducts counts selected products disposed of
// by the raw destination gate before reliable identity assignment.
func (c *Collector) RecordRawDestinationRefusedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	if c.rawDestinationRefusedKnown {
		counterutil.Add(&c.rawDestinationRefusedPacketProducts, count, &c.counterSaturated)
	}
}
