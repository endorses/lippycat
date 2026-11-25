//go:build hunter || all

package stats

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// EnableBestEffortHandoffCounters qualifies the optional diagnostic when an
// actual best-effort sender is composed. It never resets the source lifetime.
func (c *Collector) EnableBestEffortHandoffCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.bestEffortHandedOffKnown = true
}

// RecordBestEffortHandedOffPacketProducts records only successful whole-message
// Send products. Success means local transport handoff, not remote custody.
func (c *Collector) RecordBestEffortHandedOffPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.bestEffortHandedOffPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsForwarded, count, &c.counterSaturated)
}
