package eventforwarding

import (
	"crypto/rand"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// DeliverySnapshot describes this client lifetime's observed work, independently
// of retained loss coverage, wall time, or remote deduplication. Overlapping
// attempt and ACK observations must not be summed as unique delivered products.
type DeliverySnapshot struct {
	CounterEpoch                                                        string
	CountersSaturated                                                   bool
	BatchSendAttempts, EventProductSendAttempts                         uint64
	RepeatBatchSendAttempts, RepeatEventProductSendAttempts             uint64
	UnclassifiedBatchSendAttempts, UnclassifiedEventProductSendAttempts uint64
	AcknowledgedBatches, AcknowledgedEventProducts                      uint64
	ACKControls, DuplicateACKControls, NonadvancingACKControls          uint64
	IndependentLossReportAttempts, IndependentLossReportSuccesses       uint64
}

type deliveryCounters struct {
	mu             sync.Mutex
	snapshot       DeliverySnapshot
	highestAttempt uint64
	hasAttempt     bool
	lastACK        uint64
	hasACK         bool
}

func newDeliveryCounters() deliveryCounters {
	return deliveryCounters{snapshot: DeliverySnapshot{CounterEpoch: rand.Text()}}
}

func (d *deliveryCounters) add(target *uint64, count uint64) {
	next, overflow := counterutil.Sum(*target, count)
	*target = next
	d.snapshot.CountersSaturated = d.snapshot.CountersSaturated || overflow
}

func (d *deliveryCounters) recordAttempt(sequence, products uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.add(&d.snapshot.BatchSendAttempts, 1)
	d.add(&d.snapshot.EventProductSendAttempts, products)
	// A bounded highest-attempt classifier deliberately makes no claim about
	// earlier sequences or process history reconstructed from durable records.
	if d.hasAttempt && sequence == d.highestAttempt {
		d.add(&d.snapshot.RepeatBatchSendAttempts, 1)
		d.add(&d.snapshot.RepeatEventProductSendAttempts, products)
	} else if d.hasAttempt && sequence < d.highestAttempt {
		d.add(&d.snapshot.UnclassifiedBatchSendAttempts, 1)
		d.add(&d.snapshot.UnclassifiedEventProductSendAttempts, products)
	}
	if !d.hasAttempt || sequence > d.highestAttempt {
		d.highestAttempt = sequence
	}
	d.hasAttempt = true
}

func (d *deliveryCounters) recordLossReport(success bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if success {
		d.add(&d.snapshot.IndependentLossReportSuccesses, 1)
	} else {
		d.add(&d.snapshot.IndependentLossReportAttempts, 1)
	}
}

// acknowledge holds the diagnostic barrier across the spool commit so a combined
// snapshot cannot observe retired custody without its matching outcome counts.
// No network callback or sink callback runs under this barrier.
func (c *Client) acknowledge(sequence uint64) error {
	d := &c.delivery
	d.mu.Lock()
	defer d.mu.Unlock()
	outcome, err := c.spool.AckOfferedOutcome(c.config.SourceNodeID, c.config.ProducerSessionID, sequence)
	if err != nil && !outcome.Committed {
		return err
	}
	d.add(&d.snapshot.ACKControls, 1)
	if d.hasACK && sequence == d.lastACK {
		d.add(&d.snapshot.DuplicateACKControls, 1)
	}
	if !outcome.Committed {
		d.add(&d.snapshot.NonadvancingACKControls, 1)
	}
	d.add(&d.snapshot.AcknowledgedBatches, outcome.RetiredBatches)
	d.add(&d.snapshot.AcknowledgedEventProducts, outcome.RetiredEventProducts)
	d.lastACK, d.hasACK = sequence, true
	return err
}

func (c *Client) DeliverySnapshot() DeliverySnapshot {
	if c == nil {
		return DeliverySnapshot{}
	}
	c.delivery.mu.Lock()
	defer c.delivery.mu.Unlock()
	return c.delivery.snapshot
}

func (c *Client) deliveryAndSpoolSnapshot() (DeliverySnapshot, eventspool.LossSnapshot) {
	c.delivery.mu.Lock()
	defer c.delivery.mu.Unlock()
	return c.delivery.snapshot, c.spool.LossMetadataSnapshot()
}
