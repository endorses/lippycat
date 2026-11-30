package ntp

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

type Association struct {
	Status      AssociationStatus
	ID          string
	RequestSeen bool
}

type Config struct {
	MaxEntries int
	MaxBytes   int64
	Timeout    time.Duration
}

func DefaultConfig() Config {
	return Config{MaxEntries: 4096, MaxBytes: 4 << 20, Timeout: 30 * time.Second}
}

// Each entry retains only fixed-size digests, timestamps, and flags. This
// conservative charge includes the entry, map key, and map overhead allowance;
// packet bytes, scope strings and endpoint strings are never retained.
const AssociationEntryBytes int64 = 256

type Stats struct {
	// CounterEpoch and CountersSaturated describe this owner's cumulative lower bounds.
	CounterEpoch                                                   string
	CountersSaturated                                              bool
	Entries                                                        int
	Bytes                                                          int64
	Expired, Evicted, Ambiguous, Missing, CapacitySuppressed, Late uint64
}

type associationEntry struct {
	domain    clockdomain.Domain
	recency   uint64
	id        [32]byte
	first     time.Time // Physical request time used for response ordering.
	admitted  time.Time // Request time on its retention clock.
	ambiguous bool
}

type associationClock struct {
	watermark, expiry             time.Time
	observationReady, expiryReady bool
}

// Associator uses a monotonic retention watermark and deterministic oldest
// eviction. Callers supply scope containing origin, producer epoch and capture
// source/input identity. Reset at every producer session boundary and EOF/close.
// Duplicate client timestamps are ambiguous even if they may be retransmissions:
// their replies cannot establish which independently observed request was echoed.
type Associator struct {
	mu                     sync.Mutex
	cfg                    Config
	entries                map[[32]byte]associationEntry
	clocks                 [clockdomain.Count]associationClock
	ownedClocks            map[clockdomain.Domain]*associationClock
	recency                uint64
	stats                  Stats
	observeCounterOverflow func() // Immutable; called once under mu, nonblocking and non-reentrant.
}

func NewAssociator(cfg Config) (*Associator, error) {
	return NewAssociatorWithCounterObserver(cfg, nil)
}

// NewAssociatorWithCounterObserver observes the first cumulative diagnostic
// overflow. observe runs under the owner mutex and must be nonblocking and
// non-reentrant; it must not call Stats or change association ownership.
func NewAssociatorWithCounterObserver(cfg Config, observe func()) (*Associator, error) {
	if cfg.MaxEntries <= 0 || cfg.MaxBytes <= 0 || cfg.Timeout <= 0 {
		return nil, fmt.Errorf("NTP association limits and timeout must be positive")
	}
	return &Associator{cfg: cfg, entries: make(map[[32]byte]associationEntry), stats: Stats{CounterEpoch: rand.Text()}, observeCounterOverflow: observe}, nil
}

// incrementCounter changes only diagnostics; association outcomes and bounded
// entry/byte accounting remain independent. The caller holds a.mu.
func (a *Associator) incrementCounter(value *uint64) {
	next, overflow := counterutil.Sum(*value, 1)
	if overflow && !a.stats.CountersSaturated {
		a.stats.CountersSaturated = true
		if a.observeCounterOverflow != nil {
			a.observeCounterOverflow()
		}
	}
	*value = next
}

func associationKey(scope string, client, server netip.AddrPort, raw uint64) [32]byte {
	h := sha256.New()
	// Hashing scope first bounds retained state regardless of the caller's scope.
	scopeHash := sha256.Sum256([]byte(scope))
	h.Write(scopeHash[:])
	for _, ep := range []netip.AddrPort{client, server} {
		addr := ep.Addr().Unmap().As16()
		h.Write(addr[:])
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], ep.Port())
		h.Write(port[:])
	}
	var timestamp [8]byte
	binary.BigEndian.PutUint64(timestamp[:], raw)
	h.Write(timestamp[:])
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

func (a *Associator) advance(domain clockdomain.Domain, at time.Time) {
	c := a.clock(domain)
	if !c.observationReady || at.After(c.watermark) {
		c.watermark, c.observationReady = at, true
	}
	a.expireIdle(domain, at)
}
func (a *Associator) expireIdle(domain clockdomain.Domain, at time.Time) {
	c := a.clock(domain)
	if !c.expiryReady || at.After(c.expiry) {
		c.expiry, c.expiryReady = at, true
	}
	cutoff := c.expiry.Add(-a.cfg.Timeout)
	for key, entry := range a.entries {
		if entry.domain == domain && !entry.admitted.After(cutoff) {
			delete(a.entries, key)
			a.incrementCounter(&a.stats.Expired)
		}
	}
}
func (a *Associator) Advance(at time.Time)    { a.AdvanceDomain(clockdomain.Live, at) }
func (a *Associator) ExpireIdle(at time.Time) { a.ExpireIdleDomain(clockdomain.Live, at) }
func (a *Associator) AdvanceDomain(domain clockdomain.Domain, at time.Time) {
	if !domain.ValidRetention() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.advance(domain, at)
}
func (a *Associator) ExpireIdleDomain(domain clockdomain.Domain, at time.Time) {
	if !domain.ValidRetention() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireIdle(domain, at)
}
func (a *Associator) ResetDomain(domain clockdomain.Domain) {
	if !domain.ValidRetention() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, entry := range a.entries {
		if entry.domain == domain {
			delete(a.entries, key)
		}
	}
	if domain >= clockdomain.Count {
		delete(a.ownedClocks, domain)
	} else {
		a.clocks[domain] = associationClock{}
	}
}

func (a *Associator) Observe(scope string, src, dst netip.AddrPort, at time.Time, o *Observation) Association {
	return a.observe(clockdomain.Live, scope, src, dst, at, at, o, !at.IsZero())
}

// ObserveDomain receives a known capture time; Go zero is a valid supplied date.
func (a *Associator) ObserveDomain(domain clockdomain.Domain, scope string, src, dst netip.AddrPort, at time.Time, o *Observation) Association {
	return a.ObserveDomainAt(domain, scope, src, dst, at, at, o)
}

// ObserveDomainAt keeps the physical message time for chronology and exchange
// identity, while retainedAt belongs to the domain's admission and expiry clock.
func (a *Associator) ObserveDomainAt(domain clockdomain.Domain, scope string, src, dst netip.AddrPort, at, retainedAt time.Time, o *Observation) Association {
	return a.observe(domain, scope, src, dst, at, retainedAt, o, true)
}

func (a *Associator) observe(domain clockdomain.Domain, scope string, src, dst netip.AddrPort, at, retainedAt time.Time, o *Observation, known bool) Association {
	if !domain.ValidRetention() {
		return Association{Status: AssociationNotApplicable}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if known {
		a.advance(domain, retainedAt)
	}
	clock := a.clock(domain)
	if o == nil || o.Mode != 3 && o.Mode != 4 {
		return Association{Status: AssociationNotApplicable}
	}
	if o.Partial || o.Truncated || scope == "" || !known || !src.IsValid() || !dst.IsValid() || !associationEndpoint(src) || !associationEndpoint(dst) {
		a.incrementCounter(&a.stats.Missing)
		return Association{Status: AssociationMissing}
	}
	if !retainedAt.After(clock.expiry.Add(-a.cfg.Timeout)) {
		a.incrementCounter(&a.stats.Late)
		return Association{Status: AssociationExpired}
	}
	client, server, raw := src, dst, o.Transmit.Raw
	if o.Mode == 4 {
		client, server, raw = dst, src, o.Origin.Raw
	}
	if raw == 0 {
		a.incrementCounter(&a.stats.Missing)
		return Association{Status: AssociationMissing}
	}
	key := associationKey(scope, client, server, raw)
	if domain != clockdomain.Live {
		input := append([]byte(domain.Prefix()), key[:]...)
		key = sha256.Sum256(input)
	}
	entry, found := a.entries[key]
	if o.Mode == 4 {
		if !found || at.Before(entry.first) {
			a.incrementCounter(&a.stats.Missing)
			return Association{Status: AssociationMissing}
		}
		if entry.ambiguous {
			a.incrementCounter(&a.stats.Ambiguous)
			return Association{Status: AssociationAmbiguous, RequestSeen: true}
		}
		return Association{Status: AssociationUnique, ID: hex.EncodeToString(entry.id[:]), RequestSeen: true}
	}
	if found {
		entry.ambiguous = true
		a.entries[key] = entry
		a.incrementCounter(&a.stats.Ambiguous)
		return Association{Status: AssociationAmbiguous, RequestSeen: true}
	}
	// An out-of-order request cannot revive evicted or expired state, even
	// when its timestamp is still inside the configured timeout window.
	if clock.observationReady && retainedAt.Before(clock.watermark) {
		a.incrementCounter(&a.stats.Late)
		return Association{Status: AssociationExpired}
	}
	if a.cfg.MaxBytes < AssociationEntryBytes {
		a.incrementCounter(&a.stats.CapacitySuppressed)
		return Association{Status: AssociationCapacitySuppressed}
	}
	for len(a.entries) >= a.cfg.MaxEntries || int64(len(a.entries)+1)*AssociationEntryBytes > a.cfg.MaxBytes {
		a.evict()
	}

	// Distinguish a later reuse of an expired request timestamp from its old exchange.
	var idInput [52]byte
	copy(idInput[:32], key[:])
	binary.BigEndian.PutUint64(idInput[32:40], uint64(at.Unix()))
	binary.BigEndian.PutUint32(idInput[40:], uint32(at.Nanosecond()))
	a.recency++
	identity := idInput[:44]
	if domain == clockdomain.NativeLiveFlow {
		// Native elapsed expiry can separate new requests with identical wire and
		// physical capture times. A new admission is a new exchange in that case.
		binary.BigEndian.PutUint64(idInput[44:], a.recency)
		identity = idInput[:]
	}
	entry = associationEntry{domain: domain, recency: a.recency, id: sha256.Sum256(identity), first: at, admitted: retainedAt}
	a.entries[key] = entry
	return Association{Status: AssociationRequest, ID: hex.EncodeToString(entry.id[:]), RequestSeen: true}
}

func (a *Associator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.stats
	s.Entries, s.Bytes = len(a.entries), int64(len(a.entries))*AssociationEntryBytes
	return s
}

func (a *Associator) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.entries)
	a.clocks = [clockdomain.Count]associationClock{}
	clear(a.ownedClocks)
}

func associationEndpoint(ep netip.AddrPort) bool {
	addr := ep.Addr().Unmap()
	return !addr.IsUnspecified() && !addr.IsMulticast() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// Preserve each domain's oldest-first policy; global pressure arbitrates those
// candidates by logical admission order instead of incomparable capture dates.
func (a *Associator) evict() {
	candidates := make(map[clockdomain.Domain][32]byte)
	entries := make(map[clockdomain.Domain]associationEntry)
	found := make(map[clockdomain.Domain]bool)
	for k, e := range a.entries {
		d := e.domain
		old := entries[d]
		if !found[d] || e.admitted.Before(old.admitted) || e.admitted.Equal(old.admitted) && keyLess(k, candidates[d]) {
			candidates[d], entries[d], found[d] = k, e, true
		}
	}
	var oldest [32]byte
	var prior associationEntry
	have := false
	for d, e := range entries {
		if found[d] && (!have || e.recency < prior.recency || e.recency == prior.recency && e.domain < prior.domain) {
			oldest, prior, have = candidates[d], e, true
		}
	}
	if have {
		delete(a.entries, oldest)
		a.incrementCounter(&a.stats.Evicted)
	}
}

func (a *Associator) clock(domain clockdomain.Domain) *associationClock {
	if domain < clockdomain.Count {
		return &a.clocks[domain]
	}
	if a.ownedClocks == nil {
		a.ownedClocks = make(map[clockdomain.Domain]*associationClock)
	}
	c := a.ownedClocks[domain]
	if c == nil {
		c = &associationClock{}
		a.ownedClocks[domain] = c
	}
	return c
}

func keyLess(a, b [32]byte) bool { return string(a[:]) < string(b[:]) }

// ReplayClockRetentionBytes is the logical descriptor cost of one owned clock.
func ReplayClockRetentionBytes() uint64 {
	return uint64(unsafe.Sizeof(associationClock{}) + unsafe.Sizeof(clockdomain.Domain(0)) + unsafe.Sizeof((*associationClock)(nil)))
}
