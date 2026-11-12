//go:build hunter || all

package packetforwarding

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"google.golang.org/protobuf/proto"
)

// DeliveryCounters observes transport attempts and committed receipt outcomes.
// Its process-local epoch survives stream replacement, but never a new collector.
// The lock order is counters, then spool; no lock is held across wire I/O.
type DeliveryCounters struct {
	mu               sync.Mutex
	spool            *packetspool.Spool
	values           management.RawPacketDeliveryCounters
	frontierIdentity packetspool.Identity
	highestSequence  uint64
	hasAttempt       bool
	forwarded        func(uint64)
}

// NewDeliveryCounters creates an observer for exactly one immutable spool owner.
func NewDeliveryCounters(spool *packetspool.Spool) (*DeliveryCounters, error) {
	return NewDeliveryCountersWithForwarded(spool, nil)
}

// NewDeliveryCountersWithForwarded reports packet products at the committed ACK
// boundary, including when subsequent cleanup fails or the sender is canceled.
// forwarded must not block or call back into the counters or spool.
func NewDeliveryCountersWithForwarded(spool *packetspool.Spool, forwarded func(uint64)) (*DeliveryCounters, error) {
	if spool == nil {
		return nil, errors.New("delivery counters require a spool")
	}
	var epoch [16]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, fmt.Errorf("create delivery counter epoch: %w", err)
	}
	return &DeliveryCounters{spool: spool, frontierIdentity: spool.Identity(), forwarded: forwarded, values: management.RawPacketDeliveryCounters{Epoch: hex.EncodeToString(epoch[:])}}, nil
}

// SnapshotWithSpool copies a coherent, read-only custody and delivery observation.
// It never expires records or changes acknowledgement state.
func (c *DeliveryCounters) SnapshotWithSpool() (packetspool.Status, *management.RawPacketDeliveryCounters) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spool.Status(), proto.Clone(&c.values).(*management.RawPacketDeliveryCounters)
}

func (c *DeliveryCounters) add(value *uint64, delta uint64) {
	if math.MaxUint64-*value < delta {
		*value = math.MaxUint64
		c.values.Saturated = true
		return
	}
	*value += delta
}

func (c *DeliveryCounters) batchAttempt(sequence uint64, packets int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(&c.values.BatchSendAttempts, 1)
	c.add(&c.values.PacketProductSendAttempts, uint64(packets))
	switch {
	case !c.hasAttempt || sequence > c.highestSequence:
		c.hasAttempt = true
		c.highestSequence = sequence
	case sequence == c.highestSequence:
		c.add(&c.values.RepeatBatchSendAttempts, 1)
		c.add(&c.values.RepeatPacketProductSendAttempts, uint64(packets))
	default:
		c.add(&c.values.UnclassifiedBatchSendAttempts, 1)
		c.add(&c.values.UnclassifiedPacketProductSendAttempts, uint64(packets))
	}
}

func (c *DeliveryCounters) lossAttempt() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(&c.values.LossSendAttempts, 1)
}

func (c *DeliveryCounters) duplicate(batch bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if batch {
		c.add(&c.values.ExactDuplicateBatchReceipts, 1)
	} else {
		c.add(&c.values.ExactDuplicateLossReceipts, 1)
	}
}

// acknowledge serializes the durable boundary and its metrics with snapshots.
// A cleanup error does not erase an already committed acknowledgement.
func (c *DeliveryCounters) acknowledge(batch bool, packets int, ack func() (packetspool.AckOutcome, error)) error {
	if c == nil {
		_, err := ack()
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	outcome, err := ack()
	if outcome.Advanced {
		if batch {
			c.add(&c.values.AcknowledgedBatches, 1)
			c.add(&c.values.AcknowledgedPacketProducts, uint64(packets))
			if c.forwarded != nil {
				c.forwarded(uint64(packets))
			}
		} else {
			c.add(&c.values.AcknowledgedLossReceipts, 1)
		}
	}
	return err
}

// ResetAttemptFrontierAfterRotation begins sequence classification for a freshly
// rotated capture identity. The caller must first join all old payload senders
// and receivers. Cumulative counters and their epoch remain run-owned.
func (c *DeliveryCounters) ResetAttemptFrontierAfterRotation(previous packetspool.Identity) error {
	if c == nil {
		return errors.New("delivery counters are unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.spool.Identity()
	if c.frontierIdentity != previous {
		return errors.New("delivery attempt frontier identity changed")
	}
	if current == previous || current.SessionID == previous.SessionID || current.CaptureEpoch == previous.CaptureEpoch {
		return errors.New("delivery attempt frontier requires a fresh producer session and capture epoch")
	}
	if current.SourceID != previous.SourceID || current.DestinationID != previous.DestinationID || current.AckScope != previous.AckScope || current.Protection != previous.Protection {
		return errors.New("delivery attempt frontier cannot change custody authority")
	}
	c.frontierIdentity = current
	c.highestSequence = 0
	c.hasAttempt = false
	return nil
}
