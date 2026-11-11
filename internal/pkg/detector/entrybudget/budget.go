// Package entrybudget shares retained detector entry limits across scoped owners.
package entrybudget

import "sync"

type Pool struct {
	mu          sync.Mutex
	limit, used uint64
	reclaim     func() bool
}
type Counter struct {
	pool *Pool
	held uint64
}

func New(limit int) *Pool {
	if limit <= 0 {
		panic("nonpositive detector entry budget")
	}
	return &Pool{limit: uint64(limit)}
}
func (p *Pool) Counter() *Counter { return &Counter{pool: p} }

// SetReclaimer installs an owner-serialized attempt to release expired siblings.
// It never runs under the pool lock and must not reclaim the caller's entry lock.
func (p *Pool) SetReclaimer(reclaim func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reclaim = reclaim
}
func (c *Counter) Acquire() bool {
	if c == nil {
		return true
	}
	p := c.pool
	for {
		p.mu.Lock()
		if p.used < p.limit {
			p.used++
			c.held++
			p.mu.Unlock()
			return true
		}
		reclaim := p.reclaim
		p.mu.Unlock()
		if reclaim == nil || !reclaim() {
			return false
		}
	}
}
func (c *Counter) Release(n uint64) {
	if c == nil {
		return
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if n > c.held || n > p.used {
		panic("detector entry budget release underflow")
	}
	c.held -= n
	p.used -= n
}
func (c *Counter) Held() uint64 {
	if c == nil {
		return 0
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	return c.held
}
func (p *Pool) Used() uint64 { p.mu.Lock(); defer p.mu.Unlock(); return p.used }
