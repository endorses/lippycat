package dns

import (
	"container/heap"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// CorrelationConfig bounds pending requests and ambiguity/consumption tombstones.
// Bytes cover logical entry/key descriptors and owned scope text, excluding map
// buckets and allocator caches. Zero fields select defaults; negatives are errors.
type CorrelationConfig struct {
	MaxPending int
	MaxBytes   uint64
	MaxAge     time.Duration
}

func DefaultCorrelationConfig() CorrelationConfig {
	return CorrelationConfig{MaxPending: 10000, MaxBytes: 16 << 20, MaxAge: 30 * time.Second}
}

type CorrelationInput struct {
	Scope               string
	Transport           uint8
	Source, Destination netip.AddrPort
	Generation          uint64
	ID                  uint16
	Opcode              uint8
	QuestionIdentity    [32]byte
	QuestionCount       uint16
	Response            bool
	TimestampKnown      bool // An explicit physical Go-zero is distinct from unavailable time.
	ObservedAt          time.Time
}
type CorrelationResult struct {
	Correlated bool
	RTT        time.Duration
}

// CorrelationStats counts analysis admissions, never missing packets or events.
type CorrelationStats struct {
	Entries, Pending, Tombstones                            int
	Bytes                                                   uint64
	Requests, Responses, Correlated, Ambiguous, Expired     uint64
	CapacityRefused, Quarantined, Invalid, Stale, Unclocked uint64
}

type correlationKey struct {
	scope          string
	client, server netip.AddrPort
	generation     uint64
	id             uint16
	transport      uint8
}
type correlationState uint8

const (
	correlationPending correlationState = iota
	correlationAmbiguous
	correlationConsumed
)

type correlationEntry struct {
	key                correlationKey
	question           [32]byte
	questionCount      uint16
	opcode             uint8
	observed, deadline time.Time
	state              correlationState
	bytes              uint64
	index              int
	awaitingClock      bool
}
type correlationExpiry []*correlationEntry

func (h correlationExpiry) Len() int           { return len(h) }
func (h correlationExpiry) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }
func (h correlationExpiry) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *correlationExpiry) Push(value any) {
	e := value.(*correlationEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *correlationExpiry) Pop() any {
	old := *h
	n := len(old) - 1
	e := old[n]
	old[n] = nil
	e.index = -1
	*h = old[:n]
	return e
}

// Correlator serializes its own state. Observation time drives a monotonic expiry
// watermark; live callers may Advance during idle periods. No goroutine is owned.
// Refused new requests quarantine new admissions through their bounded age window,
// so an untracked request cannot masquerade as a later newly admitted ID owner.
// This is bounded-age correlation, not proof against arbitrarily late traffic.
type Correlator struct {
	mu                              sync.Mutex
	config                          CorrelationConfig
	entries                         map[correlationKey]*correlationEntry
	expiry                          correlationExpiry
	watermark, quarantine           time.Time
	watermarkKnown, quarantineKnown bool
	stats                           CorrelationStats
	externalBytes                   uint64 // tracker-owned native framing shares MaxBytes
	unclockedEntries                bool
	untrackedUnclocked              bool
}

func NormalizeCorrelationConfig(config CorrelationConfig) (CorrelationConfig, error) {
	defaults := DefaultCorrelationConfig()
	if config.MaxPending < 0 || config.MaxAge < 0 {
		return config, fmt.Errorf("DNS correlation count and age must be non-negative")
	}
	if config.MaxPending == 0 {
		config.MaxPending = defaults.MaxPending
	}
	if config.MaxBytes == 0 {
		config.MaxBytes = defaults.MaxBytes
	}
	if config.MaxAge == 0 {
		config.MaxAge = defaults.MaxAge
	}
	return config, nil
}
func NewCorrelator(config CorrelationConfig) (*Correlator, error) {
	config, err := NormalizeCorrelationConfig(config)
	if err != nil {
		return nil, err
	}
	return &Correlator{config: config, entries: make(map[correlationKey]*correlationEntry)}, nil
}

// Include both the map key and the entry's heap/map value descriptors. Heap spare
// capacity and map buckets are allocator capacity, excluded from logical bytes.
func correlationEntryBytes(scope string) uint64 {
	return uint64(unsafe.Sizeof(correlationKey{})) + uint64(unsafe.Sizeof(correlationEntry{})) + 2*uint64(unsafe.Sizeof((*correlationEntry)(nil))) + uint64(len(scope))
}
func (c *Correlator) advance(now time.Time) {
	if !c.watermarkKnown || now.After(c.watermark) {
		c.watermark = now
		c.watermarkKnown = true
	}
	for len(c.expiry) > 0 && !c.expiry[0].deadline.After(c.watermark) {
		e := heap.Pop(&c.expiry).(*correlationEntry)
		delete(c.entries, e.key)
		c.stats.Bytes -= e.bytes
		c.stats.Expired++
	}
}
func (c *Correlator) Advance(now time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.advance(now) }
func (c *Correlator) Observe(input CorrelationInput) CorrelationResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result CorrelationResult
	if input.Scope == "" || (input.Transport != 6 && input.Transport != 17) || (input.Transport == 6 && input.Generation == 0) || !input.Source.IsValid() || !input.Destination.IsValid() || input.Source.Port() == 0 || input.Destination.Port() == 0 || input.Opcode > 15 || input.QuestionCount == 0 {
		c.stats.Invalid++
		return result
	}
	if input.ObservedAt.IsZero() && !input.TimestampKnown {
		return c.observeUnclocked(input)
	}
	if !c.watermarkKnown || input.ObservedAt.After(c.watermark) {
		c.watermark = input.ObservedAt
		c.watermarkKnown = true
	}
	c.anchorUnclocked()
	c.advance(input.ObservedAt)
	if !input.ObservedAt.Add(c.config.MaxAge).After(c.watermark) {
		c.stats.Stale++
		return result
	}
	key := correlationInputKey(input)
	if input.Response {
		c.stats.Responses++
	} else {
		c.stats.Requests++
	}
	entry := c.entries[key]
	if input.Response {
		if entry == nil || entry.state != correlationPending || input.ObservedAt.Before(entry.observed) {
			return result
		}
		if entry.question != input.QuestionIdentity || entry.questionCount != input.QuestionCount || entry.opcode != input.Opcode {
			entry.state = correlationAmbiguous
			c.stats.Ambiguous++
			return result
		}
		entry.state = correlationConsumed
		c.stats.Correlated++
		return CorrelationResult{Correlated: true, RTT: input.ObservedAt.Sub(entry.observed)}
	}
	if entry != nil {
		if entry.state != correlationAmbiguous {
			entry.state = correlationAmbiguous
			c.stats.Ambiguous++
		}
		// A reused key remains unavailable through the newest request's age window.
		deadline := input.ObservedAt.Add(c.config.MaxAge)
		if deadline.After(entry.deadline) {
			entry.deadline = deadline
			heap.Fix(&c.expiry, entry.index)
		}
		return result
	}
	bytes := correlationEntryBytes(input.Scope)
	if c.quarantineKnown && c.watermark.Before(c.quarantine) {
		c.stats.Quarantined++
		c.extendQuarantine(input.ObservedAt)
		return result
	}
	if len(c.entries) >= c.config.MaxPending || bytes > c.config.MaxBytes-c.stats.Bytes-c.externalBytes {
		c.stats.CapacityRefused++
		c.extendQuarantine(input.ObservedAt)
		return result
	}
	key.scope = strings.Clone(input.Scope)
	entry = &correlationEntry{key: key, question: input.QuestionIdentity, questionCount: input.QuestionCount, opcode: input.Opcode, observed: input.ObservedAt, deadline: input.ObservedAt.Add(c.config.MaxAge), bytes: bytes}
	c.entries[key] = entry
	heap.Push(&c.expiry, entry)
	c.stats.Bytes += bytes
	return result
}
func (c *Correlator) extendQuarantine(observed time.Time) {
	deadline := observed.Add(c.config.MaxAge)
	if !c.quarantineKnown || deadline.After(c.quarantine) {
		c.quarantine = deadline
		c.quarantineKnown = true
	}
}

// Reset discards association state at a capture/analysis boundary. Cumulative
// counters remain diagnostic history; the new lifetime starts with no watermark.
func (c *Correlator) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	clear(c.expiry)
	c.expiry = c.expiry[:0]
	c.stats.Bytes = 0
	c.watermark, c.quarantine = time.Time{}, time.Time{}
	c.watermarkKnown, c.quarantineKnown = false, false
	c.unclockedEntries, c.untrackedUnclocked = false, false
}

// ForgetScopeGeneration retires a TCP connection generation without disturbing
// other capture scopes. UDP has no connection generation and is left untouched.
func (c *Correlator) ForgetScopeGeneration(scope string, generation uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if key.transport == 6 && key.scope == scope && key.generation == generation {
			if entry.index >= 0 {
				heap.Remove(&c.expiry, entry.index)
			}
			delete(c.entries, key)
			c.stats.Bytes -= entry.bytes
		}
	}
}
func (c *Correlator) Stats() CorrelationStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	stats := c.stats
	stats.Entries = len(c.entries)
	for _, entry := range c.entries {
		if entry.state == correlationPending {
			stats.Pending++
		} else {
			stats.Tombstones++
		}
	}
	return stats
}

// ForgetGeneration retires all scopes belonging to one globally unique native
// TCP connection generation. Generation zero never identifies a retireable owner.
func (c *Correlator) ForgetGeneration(generation uint64) {
	if generation == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if key.transport == 6 && key.generation == generation {
			if entry.index >= 0 {
				heap.Remove(&c.expiry, entry.index)
			}
			delete(c.entries, key)
			c.stats.Bytes -= entry.bytes
		}
	}
}

func correlationInputKey(input CorrelationInput) correlationKey {
	key := correlationKey{scope: input.Scope, client: netip.AddrPortFrom(input.Source.Addr().Unmap(), input.Source.Port()), server: netip.AddrPortFrom(input.Destination.Addr().Unmap(), input.Destination.Port()), generation: input.Generation, id: input.ID, transport: input.Transport}
	if input.Transport == 17 {
		key.generation = 0
	}
	if input.Response {
		key.client, key.server = key.server, key.client
	}
	return key
}

// ObserveUnclocked carries validated wire identity without capture time authority.
// It can only invalidate ownership. No local timer establishes a new age horizon.
func (c *Correlator) ObserveUnclocked(input CorrelationInput) CorrelationResult {
	input.ObservedAt = time.Time{}
	input.TimestampKnown = false
	return c.Observe(input)
}
func (c *Correlator) observeUnclocked(input CorrelationInput) CorrelationResult {
	c.stats.Unclocked++
	if input.Response {
		c.stats.Responses++
	} else {
		c.stats.Requests++
	}
	entry := c.entries[correlationInputKey(input)]
	if entry == nil {
		c.untrackedUnclocked = true
		return CorrelationResult{}
	}
	if entry.state != correlationAmbiguous {
		entry.state = correlationAmbiguous
		c.stats.Ambiguous++
	}
	if !entry.awaitingClock {
		heap.Remove(&c.expiry, entry.index)
		entry.awaitingClock = true
	}
	c.unclockedEntries = true
	return CorrelationResult{}
}
func (c *Correlator) anchorUnclocked() {
	if c.untrackedUnclocked {
		c.extendQuarantine(c.watermark)
		c.untrackedUnclocked = false
	}
	if c.unclockedEntries {
		deadline := c.watermark.Add(c.config.MaxAge)
		for _, entry := range c.entries {
			if entry.awaitingClock {
				entry.awaitingClock = false
				if deadline.After(entry.deadline) {
					entry.deadline = deadline
				}
				heap.Push(&c.expiry, entry)
			}
		}
		c.unclockedEntries = false
	}
}

// reserveFraming is internal to the capture tracker. Correlation entries and
// native framing share one allowance; this is not a second per-stream pool.
func (c *Correlator) reserveFraming(bytes uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes > c.config.MaxBytes-c.stats.Bytes-c.externalBytes {
		return false
	}
	c.externalBytes += bytes
	return true
}
func (c *Correlator) releaseFraming(bytes uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes > c.externalBytes {
		panic("DNS framing release exceeds reservation")
	}
	c.externalBytes -= bytes
}
func (c *Correlator) framingBytes() uint64 { c.mu.Lock(); defer c.mu.Unlock(); return c.externalBytes }
