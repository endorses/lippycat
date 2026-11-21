//go:build li

package delivery

import (
	"crypto/rand"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

func newDeliveryCounterEpoch() string { return rand.Text() }

// Caller holds outcomesMu. Resource gauges are not part of this barrier.
func (c *Client) addCounterLocked(value *uint64, delta uint64) {
	next, overflow := counterutil.Sum(*value, delta)
	*value = next
	c.stats.CountersSaturated = c.stats.CountersSaturated || overflow
}

// Caller holds q.mu. These counters never participate in queue admission.
func (q *destinationQueue) addCounterLocked(value *uint64, delta uint64) {
	next, overflow := counterutil.Sum(*value, delta)
	*value = next
	q.stats.CountersSaturated = q.stats.CountersSaturated || overflow
}
func (c *Client) recordQueued(t PDUType) {
	c.outcomesMu.Lock()
	defer c.outcomesMu.Unlock()
	if t == PDUTypeX2 {
		c.addCounterLocked(&c.stats.X2Queued, 1)
	} else {
		c.addCounterLocked(&c.stats.X3Queued, 1)
	}
}
func (c *Client) recordSent(t PDUType) {
	c.outcomesMu.Lock()
	defer c.outcomesMu.Unlock()
	if t == PDUTypeX2 {
		c.addCounterLocked(&c.stats.X2Sent, 1)
	} else {
		c.addCounterLocked(&c.stats.X3Sent, 1)
	}
}
func (c *Client) recordUncertain(q *destinationQueue, size uint64) {
	c.outcomesMu.Lock()
	c.addCounterLocked(&c.stats.UncertainWrites, 1)
	c.addCounterLocked(&c.stats.UncertainBytes, size)
	c.outcomesMu.Unlock()
	q.mu.Lock()
	q.addCounterLocked(&q.stats.UncertainWrites, 1)
	q.addCounterLocked(&q.stats.UncertainBytes, size)
	q.mu.Unlock()
}
