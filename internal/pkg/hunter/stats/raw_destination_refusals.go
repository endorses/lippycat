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

// EnableCaptureQueueGateCounters marks an installed preselection gate. A
// destination refusal is observable only when the reliable raw owner is present.
func (c *Collector) EnableCaptureQueueGateCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.captureQueueGateKnown = true
}

// RecordCaptureQueueGateRefusal adds the dequeued product to its existing total
// and to the directly observed subset under the same source snapshot barrier.
func (c *Collector) RecordCaptureQueueGateRefusal(shutdown bool) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.captureQueueRetired, 1, &c.counterSaturated)
	if !c.captureQueueGateKnown {
		return
	}
	if shutdown {
		counterutil.Add(&c.captureQueueShutdownRefused, 1, &c.counterSaturated)
	} else if c.rawDestinationRefusedKnown {
		counterutil.Add(&c.captureQueueDestinationRefused, 1, &c.counterSaturated)
	}
}
