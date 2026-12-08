package capture

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// One capacity is shared by the SPI and fragment caches of a capture owner.
type espContextBudget struct {
	limit   int64
	used    atomic.Int64
	refused atomic.Bool
}

func (b *espContextBudget) reserve() bool {
	for used := b.used.Load(); used < b.limit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+1) {
			return true
		}
	}
	if b.refused.CompareAndSwap(false, true) {
		logger.Warn("ESP context admission reached its entry limit", "limit", b.limit)
	}
	return false
}

// ttlEntry holds a value with its insertion timestamp.
type ttlEntry[V any] struct {
	value     V
	timestamp time.Time
}

// ttlCache is a simple TTL-based cache with periodic eviction.
// It is safe for concurrent use.
type ttlCache[K comparable, V any] struct {
	mu      sync.RWMutex
	entries map[K]ttlEntry[V]
	ttl     time.Duration
	now     func() time.Time
	budget  *espContextBudget
	refused bool
}

// newTTLCache creates a cache where entries expire after the given TTL.
func newTTLCache[K comparable, V any](ttl time.Duration) *ttlCache[K, V] {
	return newTTLCacheWithClock[K, V](ttl, time.Now, newESPContextBudget())
}

func newTTLCacheWithClock[K comparable, V any](ttl time.Duration, now func() time.Time, budget *espContextBudget) *ttlCache[K, V] {
	return &ttlCache[K, V]{
		ttl:    ttl,
		now:    now,
		budget: budget,
	}
}

// Store refuses new context at capacity. Current evidence can still refresh.
func (c *ttlCache[K, V]) Store(key K, value V) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && !c.budget.reserve() {
		c.refused = true
		return false
	}
	if c.entries == nil {
		c.entries = make(map[K]ttlEntry[V])
	}
	c.entries[key] = ttlEntry[V]{value: value, timestamp: c.now()}
	return true
}

// Load retrieves an entry if it exists and is not expired.
func (c *ttlCache[K, V]) Load(key K) (V, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		var zero V
		return zero, false
	}
	if c.now().Sub(entry.timestamp) >= c.ttl {
		var zero V
		return zero, false
	}
	return entry.value, true
}

// Delete removes a key and releases its reservation, including for expired entries.
func (c *ttlCache[K, V]) Delete(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		delete(c.entries, key)
		c.budget.used.Add(-1)
	}
}

// Sweep removes all entries that have reached their TTL and returns the count removed.
func (c *ttlCache[K, V]) Sweep() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	removed := 0
	for k, e := range c.entries {
		if now.Sub(e.timestamp) >= c.ttl {
			delete(c.entries, k)
			removed++
		}
	}
	c.budget.used.Add(-int64(removed))
	if len(c.entries) == 0 {
		c.entries = nil
	}
	return removed
}

// Clear releases the entire namespace at a section or source boundary.
func (c *ttlCache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.budget.used.Add(-int64(len(c.entries)))
	c.entries = nil
	c.refused = false
}

func (c *ttlCache[K, V]) Refused() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.refused
}

// Len returns the number of entries (including potentially expired ones).
func (c *ttlCache[K, V]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
