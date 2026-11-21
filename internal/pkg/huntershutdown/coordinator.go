// Package huntershutdown owns the first-stop deadlines independently of worker
// joins. A deadline never transfers ownership of resources held by a worker.
package huntershutdown

import (
	"context"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
)

// Coordinator uses one monotonic origin for both budgets. Stop and deadline
// observation do not call worker code or acquire worker/resource locks.
type Coordinator struct {
	mu            sync.Mutex
	clock         pacing.Clock
	limits        Limits
	origin        time.Time
	stopped       bool
	finished      bool
	ended         time.Time
	aborted       bool
	drainFinished bool
	drainExceeded bool
	totalExceeded bool
	stop          chan struct{}
	drain         chan struct{}
	total         chan struct{}
	done          chan struct{}
	drainOnce     sync.Once
	totalOnce     sync.Once
}

func New(limits Limits, clock pacing.Clock) (*Coordinator, error) {
	normalized, err := limits.Normalize()
	if err != nil {
		return nil, err
	}
	if clock == nil {
		clock = pacing.RealClock{}
	}
	return &Coordinator{clock: clock, limits: normalized, stop: make(chan struct{}), drain: make(chan struct{}), total: make(chan struct{}), done: make(chan struct{})}, nil
}

// Stop records only the first request. Repeated requests cannot extend either
// deadline, including when a worker or a timer observer has not been scheduled.
func (c *Coordinator) Stop() {
	c.mu.Lock()
	if c.stopped || c.finished {
		c.mu.Unlock()
		return
	}
	c.origin, c.stopped = c.clock.Now(), true
	close(c.stop)
	c.mu.Unlock()
	go c.watch()
}

// Abort ends accepted-work waiting early without changing the original origin
// or total cleanup budget. Terminal storage/authority failures use this path.
func (c *Coordinator) Abort() {
	c.Stop()
	c.mu.Lock()
	c.finishDrainLocked()
	c.aborted = true
	c.mu.Unlock()
	c.drainOnce.Do(func() { close(c.drain) })
}

func (c *Coordinator) StopRequested() <-chan struct{} { return c.stop }
func (c *Coordinator) DrainDone() <-chan struct{}     { return c.drain }
func (c *Coordinator) TotalDone() <-chan struct{}     { return c.total }
func (c *Coordinator) Done() <-chan struct{}          { return c.done }

func (c *Coordinator) Stopped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped
}

func (c *Coordinator) deadlines() (time.Time, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.origin.Add(c.limits.DrainTimeout), c.origin.Add(c.limits.Timeout), c.stopped
}

// DrainExpired also checks the clock directly: a delayed timer goroutine cannot
// extend authorization to produce/send after the configured boundary.
func (c *Coordinator) DrainExpired() bool {
	c.mu.Lock()
	if c.stopped && !c.drainFinished && !c.finished && !c.clock.Now().Before(c.origin.Add(c.limits.DrainTimeout)) {
		c.drainExceeded = true
	}
	expired := c.drainExceeded
	c.mu.Unlock()
	if expired {
		c.drainOnce.Do(func() { close(c.drain) })
	}
	return expired
}

func (c *Coordinator) Aborted() bool {
	c.mu.Lock()
	aborted := c.aborted || c.drainFinished || c.finished
	c.mu.Unlock()
	return aborted || c.DrainExpired()
}

// TotalExpired retains the actual completion time. A waiter scheduled late must
// not turn an owner that finished in budget into a deadline failure.
func (c *Coordinator) TotalExpired() bool {
	c.mu.Lock()
	at := c.clock.Now()
	if c.finished {
		at = c.ended
	}
	if c.stopped && !at.Before(c.origin.Add(c.limits.Timeout)) {
		c.totalExceeded = true
	}
	expired := c.totalExceeded
	c.mu.Unlock()
	if expired {
		c.drainOnce.Do(func() { close(c.drain) })
		c.totalOnce.Do(func() { close(c.total) })
	}
	return expired
}

// FinishDrain fixes the drain result before cancellation/join-only cleanup.
// Cleanup can consume the remaining total budget without extending delivery.
func (c *Coordinator) FinishDrain() {
	c.mu.Lock()
	c.finishDrainLocked()
	c.mu.Unlock()
	c.drainOnce.Do(func() { close(c.drain) })
}

func (c *Coordinator) finishDrainLocked() {
	if c.stopped && !c.drainFinished && !c.clock.Now().Before(c.origin.Add(c.limits.DrainTimeout)) {
		c.drainExceeded = true
	}
	c.drainFinished = true
}

// Complete belongs exclusively to the actual cleanup owner, after every join
// and resource release. Neither a deadline observer nor a caller may invoke it.
func (c *Coordinator) Complete() {
	c.mu.Lock()
	if c.finished {
		c.mu.Unlock()
		return
	}
	c.finishDrainLocked()
	c.ended, c.finished = c.clock.Now(), true
	close(c.done)
	c.mu.Unlock()
	c.drainOnce.Do(func() { close(c.drain) })
	c.totalOnce.Do(func() { close(c.total) })
}

func (c *Coordinator) watch() {
	drainAt, totalAt, _ := c.deadlines()
	drain := c.clock.NewTimer(max(0, drainAt.Sub(c.clock.Now())))
	total := c.clock.NewTimer(max(0, totalAt.Sub(c.clock.Now())))
	defer drain.Stop()
	defer total.Stop()
	drainTick := drain.Chan()
	for {
		select {
		case <-c.done:
			return
		case <-drainTick:
			c.DrainExpired()
			drainTick = nil
		case <-total.Chan():
			c.TotalExpired()
			return
		}
	}
}

// DrainContext supplies the existing absolute drain deadline to finalization
// and delivery operations. The parent contributes values, never a fresh budget.
func (c *Coordinator) DrainContext(parent context.Context) context.Context {
	drain, _, present := c.deadlines()
	return phaseContext{Context: context.WithoutCancel(parent), owner: c, deadline: drain, hasDeadline: present}
}

func (c *Coordinator) TotalContext(parent context.Context) context.Context {
	_, total, present := c.deadlines()
	return phaseContext{Context: context.WithoutCancel(parent), owner: c, total: true, deadline: total, hasDeadline: present}
}

type phaseContext struct {
	context.Context
	owner       *Coordinator
	total       bool
	deadline    time.Time
	hasDeadline bool
}

func (p phaseContext) Deadline() (time.Time, bool) {
	return p.deadline, p.hasDeadline
}

func (p phaseContext) Done() <-chan struct{} {
	if p.total {
		return p.owner.total
	}
	return p.owner.drain
}

func (p phaseContext) Err() error {
	if p.total {
		if p.owner.TotalExpired() {
			return context.DeadlineExceeded
		}
	} else if p.owner.DrainExpired() {
		return context.DeadlineExceeded
	}
	p.owner.mu.Lock()
	aborted := p.owner.aborted || p.owner.drainFinished || p.owner.finished
	finished := p.owner.finished
	p.owner.mu.Unlock()
	if finished || !p.total && aborted {
		return context.Canceled
	}
	return nil
}
