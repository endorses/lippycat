//go:build hunter || all

package stats

import (
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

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

// EnableBestEffortDiskWriteCounter marks actual writer availability for this source.
func (c *Collector) EnableBestEffortDiskWriteCounter() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.bestEffortDiskWriteKnown = true
}

// RecordBestEffortDiskWriteFailure classifies a terminal queue refusal while
// recording each included product once in the existing queue and legacy totals.
func (c *Collector) RecordBestEffortDiskWriteFailure(products uint64) {
	c.recordDiskQueueRefusal(&c.diskWriteFailedPacketProducts, products)
}

// RecordBestEffortDiskCapacityRefusal counts products refused by the configured byte limit.
func (c *Collector) RecordBestEffortDiskCapacityRefusal(products uint64) {
	c.recordDiskQueueRefusal(&c.diskCapacityRefusedPacketProducts, products)
}

func (c *Collector) recordDiskQueueRefusal(cause *atomic.Uint64, products uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(cause, products, &c.counterSaturated)
	counterutil.Add(&c.batchQueueRefusedPacketProducts, products, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, products, &c.counterSaturated)
}

// EnableBestEffortDiskReplayCounters records that this source has composed a
// best-effort sender with a disk reader. Its totals survive route replacement.
func (c *Collector) EnableBestEffortDiskReplayCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.bestEffortDiskReplayKnown = true
}

// RecordBestEffortDiskReplayDiscards counts the reader's terminal settlement.
// Only known packet-product counts contribute to the legacy drop aggregate.
func (c *Collector) RecordBestEffortDiskReplayDiscards(products, unknownRecords uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.diskReplayDiscardedPacketProducts, products, &c.counterSaturated)
	counterutil.Add(&c.diskReplayDiscardedUnknownRecords, unknownRecords, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, products, &c.counterSaturated)
}

// EnableBestEffortDiskRetirementCounters makes both close causes observable
// once the source owns a disk overflow buffer. Replacement preserves totals.
func (c *Collector) EnableBestEffortDiskRetirementCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.bestEffortDiskRetirementKnown = true
}

// RecordBestEffortDiskRetirementDiscards records one owner's terminal close
// settlement atomically. Unknown record counts have no packet-product units.
func (c *Collector) RecordBestEffortDiskRetirementDiscards(products, unknownRecords uint64, shutdown bool) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	c.recordPacketDiscardLocked(products, shutdown, &c.retirementDiscards)
	stage := &c.diskRetirementDiscardedUnknownRecords
	if shutdown {
		stage = &c.diskShutdownDiscardedUnknownRecords
	}
	counterutil.Add(stage, unknownRecords, &c.counterSaturated)
}
