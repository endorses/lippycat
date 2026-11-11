package source

import (
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

const defaultCallFilterCacheSize = 10000
const callFilterCacheTTL = 5 * time.Minute

// cachedFilterIDs retains one call's original selecting predicate lifetimes.
// Reads do not refresh its established five-minute retention window.
type cachedFilterIDs struct {
	proof     capturepolicy.FilterSelectionProof
	filterIDs []string
	storedAt  time.Time
}

// Every retained entry owns exactly one insertion-order node. Removal unlinks
// the node immediately; there are no historical generation/tombstone records.
type cachedFilterOrder struct {
	key            string
	value          cachedFilterIDs
	previous, next *cachedFilterOrder
}

type callFilterCache struct {
	mu              sync.Mutex
	entries         map[string]*cachedFilterOrder
	oldest, newest  *cachedFilterOrder
	maxSize         int
	clock           *observationclock.Clock
	nextExpiry      time.Time
	nextExpiryKnown bool
}

func newCallFilterCache(maxSize int) *callFilterCache {
	return newCallFilterCacheWithClock(maxSize, observationclock.NewLive(nil))
}

func newCallFilterCacheWithClock(maxSize int, clock *observationclock.Clock) *callFilterCache {
	if maxSize <= 0 {
		maxSize = defaultCallFilterCacheSize
	}
	return &callFilterCache{entries: make(map[string]*cachedFilterOrder), maxSize: maxSize, clock: clock}
}

func cloneCachedFilterIDs(value cachedFilterIDs) cachedFilterIDs {
	if value.filterIDs != nil {
		ids := make([]string, len(value.filterIDs))
		for i, id := range value.filterIDs {
			ids[i] = strings.Clone(id)
		}
		value.filterIDs = ids
	}
	if value.proof != nil {
		proof := make(capturepolicy.FilterSelectionProof, len(value.proof))
		for key, fingerprint := range value.proof {
			proof[strings.Clone(key)] = fingerprint
		}
		value.proof = proof
	}
	return value
}

func (c *callFilterCache) Store(key string, value cachedFilterIDs) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(c.clock.Now())
	entry := c.entries[key]
	if entry == nil {
		if len(c.entries) >= c.maxSize {
			c.removeLocked(c.oldest)
		}
		entry = &cachedFilterOrder{key: strings.Clone(key), previous: c.newest}
		if c.newest != nil {
			c.newest.next = entry
		} else {
			c.oldest = entry
		}
		c.newest = entry
		c.entries[entry.key] = entry
	}
	entry.value = cloneCachedFilterIDs(value)
	deadline := value.storedAt.Add(callFilterCacheTTL)
	if !c.nextExpiryKnown || deadline.Before(c.nextExpiry) {
		c.nextExpiry, c.nextExpiryKnown = deadline, true
	}
}

func (c *callFilterCache) Load(key string) (cachedFilterIDs, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(c.clock.Now())
	if entry := c.entries[key]; entry != nil {
		return cloneCachedFilterIDs(entry.value), true
	}
	return cachedFilterIDs{}, false
}

func (c *callFilterCache) removeLocked(entry *cachedFilterOrder) {
	if entry == nil {
		return
	}
	if entry.previous != nil {
		entry.previous.next = entry.next
	} else {
		c.oldest = entry.next
	}
	if entry.next != nil {
		entry.next.previous = entry.previous
	} else {
		c.newest = entry.previous
	}
	delete(c.entries, entry.key)
	*entry = cachedFilterOrder{}
	if len(c.entries) == 0 {
		c.nextExpiryKnown = false
		c.nextExpiry = time.Time{}
	}
}

func (c *callFilterCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeLocked(c.entries[key])
}

func (c *callFilterCache) expireLocked(now time.Time) {
	if !c.nextExpiryKnown || now.Before(c.nextExpiry) {
		return
	}
	c.nextExpiryKnown = false
	for _, entry := range c.entries {
		deadline := entry.value.storedAt.Add(callFilterCacheTTL)
		if !now.Before(deadline) {
			c.removeLocked(entry)
			continue
		}
		if !c.nextExpiryKnown || deadline.Before(c.nextExpiry) {
			c.nextExpiry, c.nextExpiryKnown = deadline, true
		}
	}
	if !c.nextExpiryKnown {
		c.nextExpiry = time.Time{}
	}
}

func (c *callFilterCache) Expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(c.clock.Now())
}

func (c *callFilterCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(c.clock.Now())
	return len(c.entries)
}

func (c *callFilterCache) clearLocked() {
	for len(c.entries) > 0 {
		c.removeLocked(c.oldest)
	}
}

func (c *callFilterCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearLocked()
}

// A pre-start clock replacement starts a fresh retention basis. Captured proof
// timestamps from a prior clock must never be reinterpreted by another owner.
func (c *callFilterCache) SetClock(clock *observationclock.Clock) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearLocked()
	c.clock = clock
}
