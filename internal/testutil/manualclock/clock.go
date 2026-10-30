// Package manualclock provides deterministic timers for sender tests.
package manualclock

import (
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
)

type Clock struct {
	mu        sync.Mutex
	now       time.Time
	timers    map[*timer]time.Time
	Scheduled chan time.Duration
}
type timer struct {
	owner *Clock
	ch    chan time.Time
}

func New() *Clock {
	return &Clock{now: time.Unix(1, 0), timers: make(map[*timer]time.Time), Scheduled: make(chan time.Duration, 128)}
}
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *Clock) NewTimer(d time.Duration) pacing.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &timer{owner: c, ch: make(chan time.Time, 1)}
	if d <= 0 {
		t.ch <- c.now
	} else {
		c.timers[t] = c.now.Add(d)
	}
	select {
	case c.Scheduled <- d:
	default:
	}
	return t
}
func (t *timer) Chan() <-chan time.Time { return t.ch }
func (t *timer) Stop() bool {
	t.owner.mu.Lock()
	defer t.owner.mu.Unlock()
	_, ok := t.owner.timers[t]
	delete(t.owner.timers, t)
	return ok
}
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance(d)
}

// AdvanceIfScheduled atomically checks for a live timer and advances time. A
// Scheduled notification alone can refer to a timer already stopped by a flow
// change; callers must not advance past an asynchronous replacement timer.
func (c *Clock) AdvanceIfScheduled(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.timers) == 0 {
		return false
	}
	c.advance(d)
	return true
}

func (c *Clock) advance(d time.Duration) {
	c.now = c.now.Add(d)
	for t, deadline := range c.timers {
		if !deadline.After(c.now) {
			t.ch <- c.now
			delete(c.timers, t)
		}
	}
}
