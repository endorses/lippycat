//go:build hunter || all

package packetforwarding

import (
	"sync"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// replayCredit shares one conservative byte reservation between the sender's
// pending decoded batch and the receipt verifier's expected clone. It covers
// retained byte populations, not parser/encoding scratch or total Go heap.
type replayCredit struct {
	mu     sync.Mutex
	refs   int
	credit *payloadbudget.Credit
}

func newReplayCredit(credit *payloadbudget.Credit) *replayCredit {
	if credit == nil {
		return nil
	}
	return &replayCredit{refs: 1, credit: credit}
}
func (c *replayCredit) retain() *replayCredit {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refs++
	return c
}
func (c *replayCredit) release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.refs--
	last := c.refs == 0
	credit := c.credit
	if last {
		c.credit = nil
	}
	c.mu.Unlock()
	if last {
		credit.Close()
	}
}

// RetireAfterJoin releases this transport's retained byte ownership. Callers
// must first join BOTH the sole sender and control/receipt receiver. CloseSend
// alone is insufficient. This local fence neither retires nor deletes custody.
func (s *Stream) RetireAfterJoin() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transportRetired {
		return
	}
	s.transportRetired = true
	s.expected = nil
	s.observeExpected()
	s.expectedCredit.release()
	s.expectedCredit = nil
	s.expectedHolding.Close()
	s.pendingHolding.Close()
	s.losses = nil
	s.lastBatchReceipt = nil
	s.lastLossReceipt = nil
	s.lastRetirementReceipt = nil
}
