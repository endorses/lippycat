// Package observationclock provides the detector's owned retention timeline.
// It does not govern authorization, transport deadlines or elapsed telemetry.
package observationclock

import (
	"sync"
	"time"
)

// Clock preserves the greatest supplied observation. A replay clock never
// samples wall time; a live clock samples its injected current-time function.
type Clock struct {
	mu   sync.Mutex
	now  func() time.Time
	high time.Time
	seen bool
}

func NewLive(now func() time.Time) *Clock {
	if now == nil {
		now = time.Now
	}
	return &Clock{now: now}
}

func NewReplay() *Clock { return &Clock{} }

// Replay is fixed at construction and safe to read without taking the clock lock.
func (c *Clock) Replay() bool { return c.now == nil }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now != nil {
		c.advance(c.now())
	}
	return c.high
}

// Advance accepts capture time only for replay. Live owners always use their
// supplied current time, so a packet timestamp cannot move the live clock.
func (c *Clock) Advance(observed time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now != nil {
		observed = c.now()
	}
	c.advance(observed)
	return c.high
}

func (c *Clock) advance(observed time.Time) {
	if !c.seen || observed.After(c.high) {
		c.high, c.seen = observed, true
	}
}
