package dhcp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

type AssociationStatus string

const (
	AssociationRequest            AssociationStatus = "request"
	AssociationUnique             AssociationStatus = "unique"
	AssociationMissing            AssociationStatus = "missing"
	AssociationAmbiguous          AssociationStatus = "ambiguous"
	AssociationExpired            AssociationStatus = "expired"
	AssociationCapacitySuppressed AssociationStatus = "capacity_suppressed"
	AssociationNotApplicable      AssociationStatus = "not_applicable"
)

// Association IDs identify scoped exchanges, never replace observed flow IDs.
// A separate ServerID identifies the server branch when a server is known.
type Association struct {
	Status   AssociationStatus
	ID       string
	ServerID string
}

type Config struct {
	MaxEntries int
	MaxBytes   int
	Timeout    time.Duration
}

func DefaultConfig() Config {
	return Config{MaxEntries: 4096, MaxBytes: 4 << 20, Timeout: 2 * time.Minute}
}

func (c Config) Validate() error {
	if c.MaxEntries <= 0 || c.MaxBytes <= 0 || c.Timeout <= 0 {
		return fmt.Errorf("DHCP association limits and timeout must be positive")
	}
	return nil
}

// EntryBytes conservatively accounts for each fixed-size entry including its
// map slot. Scope and identifiers are digested, so no caller strings or packet
// buffers remain retained. This is a state accounting bound, not a heap metric.
const EntryBytes = 512

type Stats struct {
	// CounterEpoch identifies this tracker's diagnostic lifetime, including resets.
	// It is independent of association identity and capture authority.
	CounterEpoch string
	// CountersSaturated qualifies cumulative counts as lower bounds after overflow.
	// Entries and Bytes remain exact resource gauges.
	CountersSaturated                               bool
	Entries, Bytes                                  int
	Expired, Evicted, CapacitySuppressed, Ambiguous uint64
}
type key struct {
	domain          clockdomain.Domain
	scope, identity [32]byte
	xid             uint32
	relay           netip.Addr
}
type entry struct {
	key          key
	hardware     [32]byte
	hasHardware  bool
	messageType  uint8
	server       netip.Addr
	last         time.Time // Physical request time used for response ordering.
	lastActivity time.Time // Last accepted request on its retention clock.
	sequence     uint64
	recency      uint64
	id           [32]byte
}

type trackerClock struct {
	watermark, expiry             time.Time
	observationReady, expiryReady bool
}

// Tracker is safe for concurrent callers. Callers provide a scope containing
// capture authority, producer epoch and input identity. Retention watermarks
// only advance. Reset must accompany producer-session/EOF/close boundaries.
type Tracker struct {
	mu                       sync.Mutex
	config                   Config
	entries                  map[key]entry
	clocks                   [clockdomain.Count]trackerClock
	ownedClocks              map[clockdomain.Domain]*trackerClock
	recency                  uint64
	sequence                 uint64
	stats                    Stats
	observeCountersSaturated func()
}

func NewTracker(c Config) (*Tracker, error) {
	return NewTrackerWithCounterObserver(c, nil)
}

// NewTrackerWithCounterObserver reports the first cumulative counter overflow.
// observe is immutable and runs under the tracker mutex; it must be nonblocking
// and must not reenter the tracker. It does not participate in association policy.
func NewTrackerWithCounterObserver(c Config, observe func()) (*Tracker, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Tracker{config: c, entries: make(map[key]entry), stats: Stats{CounterEpoch: rand.Text()}, observeCountersSaturated: observe}, nil
}

// addCounter requires t.mu and never applies to association or resource state.
func (t *Tracker) addCounter(value *uint64, delta uint64) {
	next, overflow := counterutil.Sum(*value, delta)
	*value = next
	if overflow && !t.stats.CountersSaturated {
		t.stats.CountersSaturated = true
		if t.observeCountersSaturated != nil {
			t.observeCountersSaturated()
		}
	}
}

func (t *Tracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.entries)
	t.clocks = [clockdomain.Count]trackerClock{}
	clear(t.ownedClocks)
	t.stats.Entries = 0
	t.stats.Bytes = 0
}

func (t *Tracker) Stats() Stats { t.mu.Lock(); defer t.mu.Unlock(); return t.stats }

// Advance and ExpireIdle preserve the original default-Live API.
func (t *Tracker) Advance(at time.Time)    { t.AdvanceDomain(clockdomain.Live, at) }
func (t *Tracker) ExpireIdle(at time.Time) { t.ExpireIdleDomain(clockdomain.Live, at) }
func (t *Tracker) AdvanceDomain(domain clockdomain.Domain, at time.Time) {
	if !domain.ValidRetention() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.advance(domain, at)
}
func (t *Tracker) advance(domain clockdomain.Domain, at time.Time) {
	c := t.clock(domain)
	if !c.observationReady || at.After(c.watermark) {
		c.watermark, c.observationReady = at, true
	}
	t.expireIdle(domain, at)
}
func (t *Tracker) ExpireIdleDomain(domain clockdomain.Domain, at time.Time) {
	if !domain.ValidRetention() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expireIdle(domain, at)
}
func (t *Tracker) expireIdle(domain clockdomain.Domain, at time.Time) {
	c := t.clock(domain)
	if !c.expiryReady || at.After(c.expiry) {
		c.expiry, c.expiryReady = at, true
	}
	t.expire(domain)
}
func (t *Tracker) ResetDomain(domain clockdomain.Domain) {
	if !domain.ValidRetention() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.entries {
		if k.domain == domain {
			delete(t.entries, k)
			t.stats.Entries--
			t.stats.Bytes -= EntryBytes
		}
	}
	if domain >= clockdomain.Count {
		delete(t.ownedClocks, domain)
	} else {
		t.clocks[domain] = trackerClock{}
	}
}

// Observe never suppresses a message; capacity and correlation loss are solely
// association outcomes. Retransmissions remain observations with the same ID.
// Responses without client identifiers match hardware only when unambiguous.
func (t *Tracker) Observe(scope string, at time.Time, m *Message) Association {
	return t.ObserveDomain(clockdomain.Live, scope, at, m)
}

// ObserveDomain accepts an explicit known capture time, including Go zero.
func (t *Tracker) ObserveDomain(domain clockdomain.Domain, scope string, at time.Time, m *Message) Association {
	return t.ObserveDomainAt(domain, scope, at, at, m)
}

// ObserveDomainAt keeps the physical message time for chronology and exchange
// identity, while retainedAt belongs to the domain's admission and expiry clock.
func (t *Tracker) ObserveDomainAt(domain clockdomain.Domain, scope string, at, retainedAt time.Time, m *Message) Association {
	if !domain.ValidRetention() {
		return Association{Status: AssociationNotApplicable}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.advance(domain, retainedAt)
	clock := t.clock(domain)
	if m == nil || m.Partial || m.Truncated || m.Role() == RoleUnknown || scope == "" {
		return Association{Status: AssociationNotApplicable}
	}
	if !retainedAt.After(clock.expiry.Add(-t.config.Timeout)) {
		return Association{Status: AssociationExpired}
	}
	hardware := sha256.Sum256(append([]byte{m.HardwareType}, m.HardwareAddress...))
	identity := hardware
	if len(m.ClientIdentifier) > 0 {
		identity = sha256.Sum256(append([]byte{0}, m.ClientIdentifier...))
	} else if len(m.HardwareAddress) == 0 {
		return Association{Status: AssociationMissing}
	}
	k := key{domain: domain, scope: sha256.Sum256([]byte(scope)), identity: identity, xid: m.TransactionID, relay: m.RelayAddress}
	if m.Role() == RoleRequest {
		// DECLINE/RELEASE carry no matching server reply. Preserve any previous
		// exchange context, but do not turn them into request/reply evidence.
		if m.MessageType == 4 || m.MessageType == 7 {
			if e, ok := t.entries[k]; ok {
				return association(AssociationNotApplicable, e, m.ServerIdentifier)
			}
			return Association{Status: AssociationNotApplicable}
		}
		if e, ok := t.entries[k]; ok {
			// A qualifying file retransmission is activity at the pass frontier.
			// Its physical timestamp still determines request order and age.
			if domain == clockdomain.Replay || domain.OwnedReplay() {
				retainedAt = clock.watermark
			}
			if at.Before(e.last) || retainedAt.Before(e.lastActivity) {
				return association(AssociationRequest, e, m.ServerIdentifier)
			}
			if retainedAt.After(e.lastActivity) {
				t.recency++
				e.recency = t.recency
			}
			e.last, e.lastActivity = at, retainedAt
			e.messageType = m.MessageType
			e.server = m.ServerIdentifier
			t.entries[k] = e
			return association(AssociationRequest, e, m.ServerIdentifier)
		}
		// Do not let reordered requests revive an exchange already expired or
		// evicted at the current watermark. No unbounded tombstones are needed.
		if clock.observationReady && retainedAt.Before(clock.watermark) {
			return Association{Status: AssociationExpired}
		}
		if t.config.MaxBytes < EntryBytes {
			t.addCounter(&t.stats.CapacitySuppressed, 1)
			return Association{Status: AssociationCapacitySuppressed}
		}
		for len(t.entries) >= t.config.MaxEntries || t.stats.Bytes > t.config.MaxBytes-EntryBytes {
			t.evict()
		}
		t.sequence++
		t.recency++
		e := entry{recency: t.recency, key: k, hardware: hardware, hasHardware: len(m.HardwareAddress) > 0, messageType: m.MessageType, server: m.ServerIdentifier, last: at, lastActivity: retainedAt, sequence: t.sequence}
		h := sha256.New()
		if domain != clockdomain.Live {
			h.Write([]byte(domain.Prefix()))
		}
		h.Write(k.scope[:])
		h.Write(k.identity[:])
		h.Write([]byte(k.relay.String()))
		var numeric [20]byte
		binary.BigEndian.PutUint32(numeric[:4], k.xid)
		binary.BigEndian.PutUint64(numeric[4:12], uint64(at.UnixNano()))
		binary.BigEndian.PutUint64(numeric[12:], t.sequence)
		h.Write(numeric[:])
		copy(e.id[:], h.Sum(nil))
		t.entries[k] = e
		t.stats.Entries++
		t.stats.Bytes += EntryBytes
		return association(AssociationRequest, e, m.ServerIdentifier)
	}
	var matched entry
	count := 0
	for _, e := range t.entries {
		if e.key.domain != domain || e.key.scope != k.scope || e.key.xid != k.xid || e.key.relay != k.relay || at.Before(e.last) {
			continue
		}
		if len(m.ClientIdentifier) > 0 {
			if e.key.identity != identity {
				continue
			}
		} else if !e.hasHardware || len(m.HardwareAddress) == 0 || e.hardware != hardware {
			continue
		}
		if m.MessageType == 2 && e.messageType != 1 {
			continue
		}
		if (m.MessageType == 5 || m.MessageType == 6) && e.messageType != 3 && e.messageType != 8 {
			continue
		}
		if e.server.IsValid() && !e.server.IsUnspecified() && e.server != m.ServerIdentifier {
			continue
		}
		matched = e
		count++
	}
	if count == 0 {
		return Association{Status: AssociationMissing}
	}
	if count > 1 {
		t.addCounter(&t.stats.Ambiguous, 1)
		return Association{Status: AssociationAmbiguous}
	}
	return association(AssociationUnique, matched, m.ServerIdentifier)
}

func association(status AssociationStatus, e entry, server netip.Addr) Association {
	a := Association{Status: status, ID: hex.EncodeToString(e.id[:16])}
	if server.IsValid() && !server.IsUnspecified() {
		h := sha256.New()
		h.Write(e.id[:])
		h.Write([]byte(server.String()))
		a.ServerID = hex.EncodeToString(h.Sum(nil)[:16])
	}
	return a
}

func (t *Tracker) expire(domain clockdomain.Domain) {
	clock := t.clock(domain)
	if !clock.expiryReady {
		return
	}
	cutoff := clock.expiry.Add(-t.config.Timeout)
	for k, e := range t.entries {
		if k.domain == domain && !e.lastActivity.After(cutoff) {
			delete(t.entries, k)
			t.stats.Entries--
			t.stats.Bytes -= EntryBytes
			t.addCounter(&t.stats.Expired, 1)
		}
	}
}

// Each clock's oldest candidate preserves its timestamp policy. Cross-domain
// pressure compares logical recency, never incomparable capture dates.
func (t *Tracker) evict() {
	candidates := make(map[clockdomain.Domain]entry)
	found := make(map[clockdomain.Domain]bool)
	for _, e := range t.entries {
		d := e.key.domain
		old := candidates[d]
		if !found[d] || e.lastActivity.Before(old.lastActivity) || e.lastActivity.Equal(old.lastActivity) && e.sequence < old.sequence {
			candidates[d], found[d] = e, true
		}
	}
	var oldest entry
	have := false
	for d, e := range candidates {
		if found[d] && (!have || e.recency < oldest.recency || e.recency == oldest.recency && e.key.domain < oldest.key.domain) {
			oldest, have = e, true
		}
	}
	if have {
		delete(t.entries, oldest.key)
		t.stats.Entries--
		t.stats.Bytes -= EntryBytes
		t.addCounter(&t.stats.Evicted, 1)
	}
}

func (t *Tracker) clock(domain clockdomain.Domain) *trackerClock {
	if domain < clockdomain.Count {
		return &t.clocks[domain]
	}
	if t.ownedClocks == nil {
		t.ownedClocks = make(map[clockdomain.Domain]*trackerClock)
	}
	c := t.ownedClocks[domain]
	if c == nil {
		c = &trackerClock{}
		t.ownedClocks[domain] = c
	}
	return c
}

// ReplayClockRetentionBytes is the logical descriptor cost of one owned clock.
func ReplayClockRetentionBytes() uint64 {
	return uint64(unsafe.Sizeof(trackerClock{}) + unsafe.Sizeof(clockdomain.Domain(0)) + unsafe.Sizeof((*trackerClock)(nil)))
}
