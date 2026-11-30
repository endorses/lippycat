//go:build hunter || all

package stats

import "github.com/endorses/lippycat/internal/pkg/counterutil"

// EnableBestEffortHandoffCounters qualifies the sender's optional counters when an
// actual best-effort sender is composed. It never resets the source lifetime.
func (c *Collector) EnableBestEffortHandoffCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.bestEffortSenderKnown = true
}

// RecordBestEffortHandedOffPacketProducts records only successful whole-message
// Send products. Success means local transport handoff, not remote custody.
func (c *Collector) RecordBestEffortHandedOffPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.bestEffortHandedOffPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsForwarded, count, &c.counterSaturated)
}

// RecordBestEffortNoStreamPacketProducts records the whole batch discarded
// before selection because the sender had no stream.
func (c *Collector) RecordBestEffortNoStreamPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.bestEffortNoStreamPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

// RecordBestEffortEncodingErrorPacketProducts records surviving products that
// could not be encoded or validated for Send after peer compatibility refusals
// have been handled separately.
func (c *Collector) RecordBestEffortEncodingErrorPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.bestEffortEncodingErrorPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}
