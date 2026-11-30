package dns

import (
	"container/heap"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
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
	Domain              clockdomain.Domain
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
	domain         clockdomain.Domain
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
type correlationClock struct {
	expiry                               correlationExpiry
	watermark, quarantine                time.Time
	watermarkKnown, quarantineKnown      bool
	unclockedEntries, untrackedUnclocked bool
}
type Correlator struct {
	mu               sync.Mutex
	config           CorrelationConfig
	entries          map[correlationKey]*correlationEntry
	correlationClock // Legacy native tracker reads the Live watermark.
	replayClock      correlationClock
	ownedClocks      map[clockdomain.Domain]*correlationClock
	stats            CorrelationStats
	externalBytes    uint64
	totalLimit       uint64
}

func (c *Correlator) clock(domain clockdomain.Domain) *correlationClock {
	if domain == clockdomain.Replay {
		return &c.replayClock
	}
	if domain == clockdomain.Live {
		return &c.correlationClock
	}
	if c.ownedClocks == nil {
		c.ownedClocks = make(map[clockdomain.Domain]*correlationClock)
	}
	clock := c.ownedClocks[domain]
	if clock == nil {
		clock = &correlationClock{}
		c.ownedClocks[domain] = clock
	}
	return clock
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
	return &Correlator{config: config, totalLimit: config.MaxBytes, entries: make(map[correlationKey]*correlationEntry)}, nil
}

// Include both the map key and the entry's heap/map value descriptors. Heap spare
// capacity and map buckets are allocator capacity, excluded from logical bytes.
func correlationEntryBytes(scope string) uint64 {
	return uint64(unsafe.Sizeof(correlationKey{})) + uint64(unsafe.Sizeof(correlationEntry{})) + 2*uint64(unsafe.Sizeof((*correlationEntry)(nil))) + uint64(len(scope))
}
func (c *Correlator) advance(now time.Time) { c.advanceDomain(clockdomain.Live, now) }
func (c *Correlator) advanceDomain(domain clockdomain.Domain, now time.Time) {
	clock := c.clock(domain)
	if !clock.watermarkKnown || now.After(clock.watermark) {
		clock.watermark = now
		clock.watermarkKnown = true
	}
	for len(clock.expiry) > 0 && !clock.expiry[0].deadline.After(clock.watermark) {
		e := heap.Pop(&clock.expiry).(*correlationEntry)
		delete(c.entries, e.key)
		c.stats.Bytes -= e.bytes
		c.stats.Expired++
	}
}
func (c *Correlator) Advance(now time.Time) { c.AdvanceDomain(clockdomain.Live, now) }
func (c *Correlator) AdvanceDomain(domain clockdomain.Domain, now time.Time) {
	if !domain.ValidRetention() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advanceDomain(domain, now)
}

// Observe retains native live requests against their externally advanced clock.
// The physical query and response timestamps still determine their order and RTT.
func (c *Correlator) Observe(input CorrelationInput) CorrelationResult {
	return c.observe(input, input.Domain != clockdomain.NativeLiveFlow)
}
func (c *Correlator) observe(input CorrelationInput, advance bool) CorrelationResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result CorrelationResult
	if !input.Domain.ValidRetention() {
		c.stats.Invalid++
		return result
	}
	clock := c.clock(input.Domain)
	if input.Scope == "" || (input.Transport != 6 && input.Transport != 17) || (input.Transport == 6 && input.Generation == 0) || !input.Source.IsValid() || !input.Destination.IsValid() || input.Source.Port() == 0 || input.Destination.Port() == 0 || input.Opcode > 15 || input.QuestionCount == 0 {
		c.stats.Invalid++
		return result
	}
	if input.ObservedAt.IsZero() && !input.TimestampKnown || !advance && !clock.watermarkKnown {
		return c.observeUnclocked(input)
	}
	if advance && (!clock.watermarkKnown || input.ObservedAt.After(clock.watermark)) {
		clock.watermark = input.ObservedAt
		clock.watermarkKnown = true
	}
	c.anchorUnclocked(input.Domain)
	c.advanceDomain(input.Domain, clock.watermark)
	if advance && !input.ObservedAt.Add(c.config.MaxAge).After(clock.watermark) {
		c.stats.Stale++
		return result
	}
	retentionAt := input.ObservedAt
	// A replay query that passes the physical stale check begins its pending
	// or ambiguity window at the current pass clock. Keep ObservedAt for RTT.
	if !advance || input.Domain == clockdomain.Replay || input.Domain.OwnedReplay() {
		retentionAt = clock.watermark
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
		deadline := retentionAt.Add(c.config.MaxAge)
		if deadline.After(entry.deadline) {
			entry.deadline = deadline
			heap.Fix(&clock.expiry, entry.index)
		}
		return result
	}
	bytes := correlationEntryBytes(input.Scope)
	if clock.quarantineKnown && clock.watermark.Before(clock.quarantine) {
		c.stats.Quarantined++
		c.extendQuarantine(input.Domain, retentionAt)
		return result
	}
	if len(c.entries) >= c.config.MaxPending || bytes > c.config.MaxBytes-c.stats.Bytes || bytes > c.totalLimit-c.stats.Bytes-c.externalBytes {
		c.stats.CapacityRefused++
		c.extendQuarantine(input.Domain, retentionAt)
		return result
	}
	key.scope = strings.Clone(input.Scope)
	entry = &correlationEntry{key: key, question: input.QuestionIdentity, questionCount: input.QuestionCount, opcode: input.Opcode, observed: input.ObservedAt, deadline: retentionAt.Add(c.config.MaxAge), bytes: bytes}
	c.entries[key] = entry
	heap.Push(&clock.expiry, entry)
	c.stats.Bytes += bytes
	return result
}
func (c *Correlator) extendQuarantine(domain clockdomain.Domain, observed time.Time) {
	clock := c.clock(domain)
	deadline := observed.Add(c.config.MaxAge)
	if !clock.quarantineKnown || deadline.After(clock.quarantine) {
		clock.quarantine = deadline
		clock.quarantineKnown = true
	}
}

// Reset discards association state at a capture/analysis boundary. Cumulative
// counters remain diagnostic history; the new lifetime starts with no watermark.
func (c *Correlator) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	c.resetClock(clockdomain.Live)
	c.resetClock(clockdomain.Replay)
	clear(c.ownedClocks)
	c.stats.Bytes = 0
}
func (c *Correlator) resetClock(domain clockdomain.Domain) {
	clock := c.clock(domain)
	clear(clock.expiry)
	*clock = correlationClock{}
}

// ResetDomain retires only one clock domain; global counters and framing custody remain.
func (c *Correlator) ResetDomain(domain clockdomain.Domain) {
	if !domain.ValidRetention() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if key.domain == domain {
			delete(c.entries, key)
			c.stats.Bytes -= entry.bytes
		}
	}
	c.resetClock(domain)
	delete(c.ownedClocks, domain)
}

// ForgetScopeGeneration retires a TCP connection generation without disturbing
// other capture scopes. UDP has no connection generation and is left untouched.
func (c *Correlator) ForgetScopeGeneration(scope string, generation uint64) {
	c.ForgetScopeGenerationDomain(clockdomain.Live, scope, generation)
}
func (c *Correlator) ForgetScopeGenerationDomain(domain clockdomain.Domain, scope string, generation uint64) {
	if !domain.ValidRetention() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if key.domain == domain && key.transport == 6 && key.scope == scope && key.generation == generation {
			if entry.index >= 0 {
				heap.Remove(&c.clock(domain).expiry, entry.index)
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
	c.ForgetGenerationDomain(clockdomain.Live, generation)
}
func (c *Correlator) ForgetGenerationDomain(domain clockdomain.Domain, generation uint64) {
	if !domain.ValidRetention() {
		return
	}
	if generation == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if key.domain == domain && key.transport == 6 && key.generation == generation {
			if entry.index >= 0 {
				heap.Remove(&c.clock(domain).expiry, entry.index)
			}
			delete(c.entries, key)
			c.stats.Bytes -= entry.bytes
		}
	}
}

func correlationInputKey(input CorrelationInput) correlationKey {
	key := correlationKey{domain: input.Domain, scope: input.Scope, client: netip.AddrPortFrom(input.Source.Addr().Unmap(), input.Source.Port()), server: netip.AddrPortFrom(input.Destination.Addr().Unmap(), input.Destination.Port()), generation: input.Generation, id: input.ID, transport: input.Transport}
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
	clock := c.clock(input.Domain)
	c.stats.Unclocked++
	if input.Response {
		c.stats.Responses++
	} else {
		c.stats.Requests++
	}
	entry := c.entries[correlationInputKey(input)]
	if entry == nil {
		clock.untrackedUnclocked = true
		return CorrelationResult{}
	}
	if entry.state != correlationAmbiguous {
		entry.state = correlationAmbiguous
		c.stats.Ambiguous++
	}
	if !entry.awaitingClock {
		heap.Remove(&clock.expiry, entry.index)
		entry.awaitingClock = true
	}
	clock.unclockedEntries = true
	return CorrelationResult{}
}
func (c *Correlator) anchorUnclocked(domain clockdomain.Domain) {
	clock := c.clock(domain)
	if clock.untrackedUnclocked {
		c.extendQuarantine(domain, clock.watermark)
		clock.untrackedUnclocked = false
	}
	if clock.unclockedEntries {
		deadline := clock.watermark.Add(c.config.MaxAge)
		for _, entry := range c.entries {
			if entry.key.domain == domain && entry.awaitingClock {
				entry.awaitingClock = false
				if deadline.After(entry.deadline) {
					entry.deadline = deadline
				}
				heap.Push(&clock.expiry, entry)
			}
		}
		clock.unclockedEntries = false
	}
}

// reserveFraming is internal to the capture tracker. Correlation entries and
// native framing share one allowance; this is not a second per-stream pool.
func (c *Correlator) reserveFraming(bytes uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes > c.totalLimit-c.stats.Bytes-c.externalBytes {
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

// ReplayClockRetentionBytes covers both query and tunneling clock descriptors.
func ReplayClockRetentionBytes() uint64 {
	return uint64(unsafe.Sizeof(correlationClock{}) + unsafe.Sizeof(tunnelingClock{}) + 2*(unsafe.Sizeof(clockdomain.Domain(0))+unsafe.Sizeof((*correlationClock)(nil))))
}
