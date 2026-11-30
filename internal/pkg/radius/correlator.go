package radius

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
)

// CorrelatorConfig limits retained association state. Zero fields select defaults.
// Now must return monotonic logical time; backwards values are clamped. Offline
// readers can supply max(previous, packet timestamp). EvidenceCurrent must check
// every criterion and generation against one current filter/task snapshot. It is
// called under the correlator lock and must not call back into this correlator.
// Without it, no references inherit, including ordinary filter references.
type CorrelatorConfig struct {
	Lifetime, QuietGuard, CleanupInterval        time.Duration
	MaxCandidates, MaxPerKey, MaxSuppressionKeys int
	CandidateBytes, TotalBytes                   int64
	Now                                          func() time.Time
	EvidenceCurrent                              func(AttributionReference) bool
}

type transactionKey struct {
	Namespace          AssociationNamespace
	Domain             clockdomain.Domain
	Owner              *ReplayOwner
	Scope              CaptureScope
	Client, Server     netip.AddrPort
	Family, Identifier uint8
}
type requestCandidate struct {
	raw         []byte
	code        uint8
	association Association
	deadline    time.Time
	refs        []AttributionReference
	bytes       int64
}
type transactionState struct {
	candidates    []requestCandidate
	guard         AssociationStatus
	awaitingClock bool
	until         time.Time
	bytes         int64
}

// CorrelatorStats counters count observations, except Expirations (candidates),
// Collisions (new competing instances), and CapacityLosses (state-loss events).
// RetainedBytes is conservative charged storage, including map/entry overhead.
type CorrelatorStats struct {
	// MatchedRequests counts observations with direct attribution once, regardless of owners.
	MatchedRequests uint64
	// StaleReferences counts rejected inherited attribution references.
	StaleReferences                                                                                  uint64
	Requests, Retransmissions, Unique, Missing, Ambiguous, Expired, Incompatible, CapacitySuppressed uint64
	Collisions, Expirations, CapacityLosses                                                          uint64
	Candidates, SuppressionKeys                                                                      int
	CandidateBytes, RetainedBytes                                                                    int64
	GlobalSuppressed                                                                                 bool
}

// Correlator serializes association decisions; no background goroutine or sink
// I/O is used. Owners may periodically call Cleanup; Process also expires state.
type correlationClock struct {
	last, nextCleanup, globalUntil  time.Time
	known, cleanupKnown, suppressed bool
}

type Correlator struct {
	mapPeak         int
	mu              sync.Mutex
	config          CorrelatorConfig
	states          map[transactionKey]*transactionState
	stats           CorrelatorStats
	counters        [clockdomain.Count]CorrelatorStats
	clocks          [clockdomain.Count]correlationClock
	closed          bool
	owners          *ReplayOwner
	ownerBytes      int64
	retiredCounters CorrelatorStats
}

// ReplayOwner is an opaque, correlator-bound historical clock. Its identity is
// owned once and may be borrowed as the wrapper lookup key until retirement.
type ReplayOwner struct {
	parent     atomic.Pointer[Correlator]
	identityMu sync.RWMutex
	prev, next *ReplayOwner
	identity   string
	clock      correlationClock
	counters   CorrelatorStats
	bytes      int64
	retired    bool
}

func (o *ReplayOwner) Identity() string {
	if o == nil {
		return ""
	}
	o.identityMu.RLock()
	defer o.identityMu.RUnlock()
	return o.identity
}

// NewReplayOwner reserves its descriptor, lookup allowance and identity in the
// existing aggregate byte budget before cloning any caller backing.
func (c *Correlator) NewReplayOwner(identity string) (*ReplayOwner, error) {
	return c.newReplayOwner(identity, 0)
}
func (c *Correlator) newReplayOwner(identity string, ancillaryBytes int64) (*ReplayOwner, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// 512 covers the clock/counter/list descriptor and wrapper map entry/bucket
	// allowance; variable wrapper storage is reserved separately by its owner.
	available := c.config.TotalBytes - c.stats.RetainedBytes
	if c.closed || identity == "" || ancillaryBytes < 0 || ancillaryBytes > available || int64(len(identity)) > available-ancillaryBytes || 512 > available-ancillaryBytes-int64(len(identity)) {
		return nil, fmt.Errorf("RADIUS replay owner unavailable or aggregate byte limit exceeded")
	}
	cost := 512 + ancillaryBytes + int64(len(identity))
	o := &ReplayOwner{identity: strings.Clone(identity), bytes: cost, next: c.owners}
	o.parent.Store(c)
	if c.owners != nil {
		c.owners.prev = o
	}
	c.owners = o
	c.ownerBytes += cost
	c.stats.RetainedBytes += cost
	return o, nil
}
func (c *Correlator) validOwner(o *ReplayOwner) bool {
	return !c.closed && o != nil && o.parent.Load() == c && !o.retired && ((o.prev == nil && c.owners == o) || (o.prev != nil && o.prev.next == o)) && (o.next == nil || o.next.prev == o)
}
func (c *Correlator) ownerError(o *ReplayOwner) error {
	if !c.validOwner(o) {
		return fmt.Errorf("invalid or retired RADIUS replay owner")
	}
	return nil
}
func (c *Correlator) clock(domain clockdomain.Domain, o *ReplayOwner) *correlationClock {
	if o != nil {
		return &o.clock
	}
	return &c.clocks[domain]
}
func (c *Correlator) counts(domain clockdomain.Domain, o *ReplayOwner) *CorrelatorStats {
	if o != nil {
		return &o.counters
	}
	return &c.counters[domain]
}
func (c *Correlator) ProcessReplayOwner(o *ReplayOwner, input *Observation, at time.Time) (*Observation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ownerError(o); err != nil {
		return nil, err
	}
	return c.processLocked(clockdomain.Replay, o, input, at, true, true, true, nil), nil
}

// processReplayOwner can consume physical facts without inventing retention
// progress when the file has not supplied an observation high-water.
func (c *Correlator) processReplayOwner(o *ReplayOwner, input *Observation, at time.Time, known, advance bool) (*Observation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ownerError(o); err != nil {
		return nil, err
	}
	if !advance && !o.clock.known {
		known = false
	}
	return c.processLocked(clockdomain.Replay, o, input, at, true, known, advance, nil), nil
}
func (o *ReplayOwner) clearOwnership() {
	o.identityMu.Lock()
	o.identity = ""
	o.identityMu.Unlock()
	o.parent.Store(nil)
}
func (c *Correlator) ProcessUnclockedReplayOwner(o *ReplayOwner, input *Observation) (*Observation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ownerError(o); err != nil {
		return nil, err
	}
	return c.processLocked(clockdomain.Replay, o, input, time.Time{}, true, false, false, nil), nil
}
func (c *Correlator) AdvanceReplayOwner(o *ReplayOwner, at time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ownerError(o); err != nil {
		return err
	}
	c.cleanupOwner(clockdomain.Replay, o, c.advanceOwner(clockdomain.Replay, o, at))
	return nil
}
func (c *Correlator) RetireReplayOwner(o *ReplayOwner) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ownerError(o); err != nil {
		return err
	}
	for key := range c.states {
		if key.Owner == o {
			c.remove(key)
		}
	}
	if o.prev != nil {
		o.prev.next = o.next
	} else {
		c.owners = o.next
	}
	if o.next != nil {
		o.next.prev = o.prev
	}
	addCounters(&c.retiredCounters, o.counters)
	c.ownerBytes -= o.bytes
	c.stats.RetainedBytes -= o.bytes
	o.retired = true
	o.clearOwnership()
	o.prev = nil
	o.next = nil
	return nil
}

// NormalizeCorrelatorConfig validates the existing limits without constructing
// a correlation owner or retaining transaction state.
func NormalizeCorrelatorConfig(config CorrelatorConfig) (CorrelatorConfig, error) {
	if config.Lifetime == 0 {
		config.Lifetime = 30 * time.Second
	}
	if config.QuietGuard == 0 {
		config.QuietGuard = config.Lifetime
	}
	if config.CleanupInterval == 0 {
		config.CleanupInterval = time.Second
	}
	if config.MaxCandidates == 0 {
		config.MaxCandidates = 65536
	}
	if config.MaxPerKey == 0 {
		config.MaxPerKey = 4
	}
	if config.MaxSuppressionKeys == 0 {
		config.MaxSuppressionKeys = 65536
	}
	if config.CandidateBytes == 0 {
		config.CandidateBytes = 64 << 20
	}
	if config.TotalBytes == 0 {
		config.TotalBytes = 96 << 20
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Lifetime < time.Second || config.Lifetime > 300*time.Second || config.QuietGuard < config.Lifetime || config.CleanupInterval <= 0 || config.MaxCandidates < 1 || config.MaxCandidates > 1048576 || config.MaxPerKey < 1 || config.MaxPerKey > 16 || config.MaxSuppressionKeys < 1 || config.MaxSuppressionKeys > 1048576 || config.CandidateBytes < 1<<20 || config.CandidateBytes > 1024<<20 || config.TotalBytes < 2<<20 || config.TotalBytes > 2048<<20 || config.TotalBytes <= config.CandidateBytes {
		return CorrelatorConfig{}, fmt.Errorf("invalid RADIUS correlator limits")
	}
	return config, nil
}

func NewCorrelator(config CorrelatorConfig) (*Correlator, error) {
	config, err := NormalizeCorrelatorConfig(config)
	if err != nil {
		return nil, err
	}
	return &Correlator{config: config, states: make(map[transactionKey]*transactionState)}, nil
}

func (c *Correlator) advance(domain clockdomain.Domain, at time.Time) time.Time {
	return c.advanceOwner(domain, nil, at)
}
func (c *Correlator) advanceOwner(domain clockdomain.Domain, owner *ReplayOwner, at time.Time) time.Time {
	clock := c.clock(domain, owner)
	if !clock.known {
		if clock.suppressed {
			clock.globalUntil = at.Add(c.config.QuietGuard)
		}
		clock.last, clock.known = at, true
		for key, state := range c.states {
			if key.Domain == domain && key.Owner == owner && state.awaitingClock {
				state.until, state.awaitingClock = at.Add(c.config.QuietGuard), false
			}
		}
	} else if at.After(clock.last) {
		clock.last = at
	}
	return clock.last
}

// AdvanceDomain advances only one explicit source clock, including known Go-zero.
// Callers may supply source progress even when no RADIUS candidate is selected.
func (c *Correlator) AdvanceDomain(domain clockdomain.Domain, at time.Time) {
	if !nativeClockDomain(domain) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.advance(domain, at)
	c.cleanup(domain, now)
}

// ResetDomain releases one domain while preserving shared limits and counters.
func (c *Correlator) ResetDomain(domain clockdomain.Domain) { c.resetDomain(domain, false) }

// ResetDomainStats starts a fresh counter epoch for one capture ingress while
// retaining the sibling counters and the sole shared resource gauges.
func (c *Correlator) ResetDomainStats(domain clockdomain.Domain) { c.resetDomain(domain, true) }
func (c *Correlator) resetDomain(domain clockdomain.Domain, resetStats bool) {
	if !nativeClockDomain(domain) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.states {
		if key.Domain == domain && key.Owner == nil {
			c.remove(key)
		}
	}
	c.clocks[domain] = correlationClock{}
	if resetStats {
		c.counters[domain] = CorrelatorStats{}
	}
}

func scopeBytes(s CaptureScope) int64 {
	return int64(len(s.OriginNodeID) + len(s.SourceID) + len(s.OperatorScope) + len(s.ProfileRevision))
}
func evidenceBytes(refs []AttributionReference) int64 {
	var n int64
	for _, r := range refs {
		n += 256 + int64(len(r.CriterionGroupID)+len(r.TaskID)) + scopeBytes(r.Scope)
		for _, p := range r.Criteria {
			n += 128 + int64(len(p.TargetKind)+len(p.FilterID)+len(p.Value))
		}
	}
	return n
}
func validAssociationScope(o *Observation) bool {
	s := o.Scope
	return (!o.associationNamespace.explicit || o.associationNamespace.known) && s.OriginNodeID != "" && s.SourceID != "" && s.OperatorScope != "" && s.ProfileRevision != "" && s.Epoch != [16]byte{} && o.Capture.ID.Epoch == s.Epoch && o.Capture.ID.Sequence != 0 && o.Endpoints.Client.IsValid() && o.Endpoints.Server.IsValid() && (o.Endpoints.IPFamily == 4 || o.Endpoints.IPFamily == 6)
}

// Process returns an owned observation. Input must be a validated ingress
// observation whose origin provenance has been authenticated by its caller.
// Existing association/inherited claims are discarded. No response is buffered.
func (c *Correlator) Process(input *Observation) *Observation {
	return c.processDomain(clockdomain.Live, input, c.config.Now(), false, true)
}

// ProcessDomain uses an explicit source timestamp; zero is a known instant.
// Backward packets cannot refresh requests or inherit from a later observation.
func (c *Correlator) ProcessDomain(domain clockdomain.Domain, input *Observation, at time.Time) *Observation {
	return c.processDomain(domain, input, at, true, true)
}

// ProcessUnclockedDomain validates and taints a transaction without timestamp
// authority. Bounded guards anchor to the next known domain progress if needed.
func (c *Correlator) ProcessUnclockedDomain(domain clockdomain.Domain, input *Observation) *Observation {
	return c.processDomain(domain, input, time.Time{}, true, false)
}
func (c *Correlator) processDomain(domain clockdomain.Domain, input *Observation, at time.Time, explicit, known bool) *Observation {
	if !nativeClockDomain(domain) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.processLocked(domain, nil, input, at, explicit, known, true, nil)
}

type liveCaptureTime struct{ physicalHigh, retention time.Time }

func (c *Correlator) advanceLiveCapture(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.advance(clockdomain.Live, at)
	c.cleanupIfDue(clockdomain.Live, nil, now)
}

func (c *Correlator) processLiveCapture(input *Observation, physical time.Time, explicit bool, physicalHigh, retention time.Time) *Observation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.processLocked(clockdomain.Live, nil, input, physical, explicit, true, true, &liveCaptureTime{physicalHigh, retention})
}

func (c *Correlator) processLocked(domain clockdomain.Domain, owner *ReplayOwner, input *Observation, at time.Time, explicit, known, advance bool, live *liveCaptureTime) *Observation {
	o := input.Clone()
	if o == nil {
		return nil
	}
	o.Association = Association{Status: AssociationUnprocessed}
	o.Inherited = nil
	if o.Message == nil {
		o.Direct = nil
		return o
	}
	// Revalidate raw bytes to keep malformed/manual messages out of state.
	m, err := Decode(o.Message.Raw)
	if err != nil || !bytes.Equal(m.Raw, o.Message.Raw) || m.Code != o.Message.Code || m.Identifier != o.Message.Identifier {
		o.Direct = nil
		return o
	}
	clock := c.clock(domain, owner)
	counters := c.counts(domain, owner)
	now := clock.last
	if known && advance {
		progress := at
		if live != nil {
			progress = live.retention
		}
		now = c.advanceOwner(domain, owner, progress)
	}
	if known {
		c.cleanupIfDue(domain, owner, now)
	}
	request := m.Code == 1 || m.Code == 4
	if request {
		counters.Requests++
		if len(o.Direct) > 0 {
			counters.MatchedRequests++
		}
	}
	finish := func(status AssociationStatus) *Observation {
		o.Association.Status = status
		if !request {
			c.countResponse(counters, status)
		}
		return o
	}
	if c.closed {
		return finish(AssociationCapacitySuppressed)
	}
	if !validAssociationScope(o) {
		return finish(AssociationMissing)
	}
	key := transactionKey{Namespace: o.associationNamespace, Domain: domain, Owner: owner, Scope: o.Scope, Client: o.Endpoints.Client, Server: o.Endpoints.Server, Family: o.Endpoints.IPFamily, Identifier: m.Identifier}
	if !known {
		if clock.suppressed {
			if clock.known {
				clock.globalUntil = now.Add(c.config.QuietGuard)
			}
			return finish(AssociationCapacitySuppressed)
		}
		c.suppress(key, AssociationAmbiguous, now)
		if state := c.states[key]; state != nil && !clock.known {
			state.awaitingClock = true
		}
		return finish(AssociationMissing)
	}
	if clock.suppressed {
		if now.Before(clock.globalUntil) {
			clock.globalUntil = now.Add(c.config.QuietGuard)
			return finish(AssociationCapacitySuppressed)
		}
		clock.suppressed = false
	}
	c.expireKey(key, now)
	if clock.suppressed {
		return finish(AssociationCapacitySuppressed)
	}
	orderingHigh := now
	if live != nil {
		orderingHigh = live.physicalHigh
	}
	if explicit && at.Before(orderingHigh) {
		// Refusing a reordered competitor must not leave a newer same-key owner
		// uniquely eligible for an otherwise indistinguishable later response.
		c.suppress(key, AssociationAmbiguous, now)
		return finish(AssociationMissing)
	}
	state := c.states[key]
	if state != nil && state.guard != "" {
		if now.Before(state.until) {
			state.until = now.Add(c.config.QuietGuard)
			return finish(state.guard)
		}
		c.remove(key)
		state = nil
	}
	// A supplied high-water may deliberately remain behind a physical request.
	// Refuse an earlier observation before either response matching or raw-byte
	// retransmission reuse; it cannot inherit an association from its future.
	if explicit && state != nil {
		for _, candidate := range state.candidates {
			if at.Before(candidate.association.RequestFirstSeen) {
				c.suppress(key, AssociationAmbiguous, now)
				return finish(AssociationMissing)
			}
		}
	}
	if !request {
		if state == nil {
			return finish(AssociationMissing)
		}
		if len(state.candidates) != 1 {
			return finish(AssociationAmbiguous)
		}
		candidate := state.candidates[0]
		if !(candidate.code == 1 && (m.Code == 2 || m.Code == 3 || m.Code == 11) || candidate.code == 4 && m.Code == 5) {
			return finish(AssociationIncompatible)
		}
		o.Association = candidate.association
		for _, ref := range candidate.refs {
			if ref.Scope != o.Scope || len(ref.Criteria) == 0 || ref.CriterionGroupID == "" {
				continue
			}
			if c.config.EvidenceCurrent == nil || !c.config.EvidenceCurrent(cloneReferences([]AttributionReference{ref})[0]) {
				counters.StaleReferences++
				continue
			}
			o.Inherited = append(o.Inherited, cloneReferences([]AttributionReference{ref})...)
		}
		return finish(AssociationUnique)
	}
	if state != nil {
		for _, candidate := range state.candidates {
			if bytes.Equal(candidate.raw, m.Raw) {
				counters.Retransmissions++
				o.Association = candidate.association
				return finish(AssociationRequest)
			}
		}
		counters.Collisions++
	}
	cost := int64(512+len(m.Raw)) + evidenceBytes(o.Direct)
	entryCost := int64(0)
	if state == nil {
		entryCost = 1024 + scopeBytes(key.Scope) + key.Namespace.retainedBytes()
	}
	if state != nil && len(state.candidates) >= c.config.MaxPerKey || c.stats.Candidates >= c.config.MaxCandidates || cost > c.config.CandidateBytes-c.stats.CandidateBytes || cost+entryCost > c.config.TotalBytes-c.stats.RetainedBytes {
		counters.CapacityLosses++
		c.suppress(key, AssociationCapacitySuppressed, now)
		return finish(AssociationCapacitySuppressed)
	}
	if state == nil {
		state = &transactionState{bytes: entryCost}
		key.Scope = ownScope(key.Scope)
		c.states[key] = state
		c.mapPeak = max(c.mapPeak, len(c.states))
		c.stats.RetainedBytes += entryCost
	}
	firstSeen := now
	if live != nil || (owner != nil && !advance) {
		firstSeen = at
	}
	association := Association{Status: AssociationRequest, RequestInstanceID: o.Capture.ID, RequestObservationID: o.Capture.ID, RequestFirstSeen: firstSeen}
	state.candidates = append(state.candidates, requestCandidate{raw: append([]byte(nil), m.Raw...), code: m.Code, association: association, deadline: now.Add(c.config.Lifetime), refs: ownReferences(o.Direct), bytes: cost})
	c.stats.Candidates++
	c.stats.CandidateBytes += cost
	c.stats.RetainedBytes += cost
	o.Association = association
	return o
}

func (c *Correlator) countResponse(counters *CorrelatorStats, s AssociationStatus) {
	switch s {
	case AssociationUnique:
		counters.Unique++
	case AssociationMissing:
		counters.Missing++
	case AssociationAmbiguous:
		counters.Ambiguous++
	case AssociationExpired:
		counters.Expired++
	case AssociationIncompatible:
		counters.Incompatible++
	case AssociationCapacitySuppressed:
		counters.CapacitySuppressed++
	}
}
func (c *Correlator) remove(key transactionKey) {
	s := c.states[key]
	if s == nil {
		return
	}
	for _, r := range s.candidates {
		c.stats.Candidates--
		c.stats.CandidateBytes -= r.bytes
		c.stats.RetainedBytes -= r.bytes
	}
	if s.guard != "" {
		c.stats.SuppressionKeys--
	}
	c.stats.RetainedBytes -= s.bytes
	delete(c.states, key)
	// Go maps retain buckets after deletion. Rebuild at half occupancy so the
	// conservative per-entry charge also bounds unused map backing storage.
	if len(c.states) == 0 || len(c.states)*2 < c.mapPeak {
		compact := make(map[transactionKey]*transactionState, len(c.states))
		for k, v := range c.states {
			compact[k] = v
		}
		c.states = compact
		c.mapPeak = len(compact)
	}
}
func (c *Correlator) suppress(key transactionKey, status AssociationStatus, now time.Time) {
	c.remove(key)
	cost := int64(1024) + scopeBytes(key.Scope) + key.Namespace.retainedBytes()
	if c.stats.SuppressionKeys >= c.config.MaxSuppressionKeys || cost > c.config.TotalBytes-c.stats.RetainedBytes {
		suppressClock := func(clock *correlationClock) {
			clock.suppressed = true
			if clock.known {
				clock.globalUntil = clock.last.Add(c.config.QuietGuard)
			}
		}
		suppressClock(c.clock(key.Domain, key.Owner))
		for existing := range c.states {
			suppressClock(c.clock(existing.Domain, existing.Owner))
		}
		c.states = make(map[transactionKey]*transactionState)
		c.mapPeak = 0
		if status != AssociationCapacitySuppressed {
			c.counts(key.Domain, key.Owner).CapacityLosses++
		}
		c.stats.Candidates = 0
		c.stats.CandidateBytes = 0
		c.stats.RetainedBytes = c.ownerBytes
		c.stats.SuppressionKeys = 0
		return
	}
	key.Scope = ownScope(key.Scope)
	c.states[key] = &transactionState{guard: status, until: now.Add(c.config.QuietGuard), bytes: cost}
	c.mapPeak = max(c.mapPeak, len(c.states))
	c.stats.SuppressionKeys++
	c.stats.RetainedBytes += cost
}
func (c *Correlator) expireKey(key transactionKey, now time.Time) {
	s := c.states[key]
	if s == nil {
		return
	}
	if s.guard != "" {
		if !s.awaitingClock && !now.Before(s.until) {
			c.remove(key)
		}
		return
	}
	expired := false
	for _, r := range s.candidates {
		if !now.Before(r.deadline) {
			c.counts(key.Domain, key.Owner).Expirations++
			expired = true
		}
	}
	if expired {
		status := AssociationExpired
		if len(s.candidates) > 1 {
			status = AssociationAmbiguous
		}
		c.suppress(key, status, now)
	}
}
func (c *Correlator) cleanup(domain clockdomain.Domain, now time.Time) {
	c.cleanupOwner(domain, nil, now)
}

func (c *Correlator) cleanupIfDue(domain clockdomain.Domain, owner *ReplayOwner, now time.Time) {
	clock := c.clock(domain, owner)
	if !clock.cleanupKnown || !now.Before(clock.nextCleanup) {
		c.cleanupOwner(domain, owner, now)
		clock.nextCleanup, clock.cleanupKnown = now.Add(c.config.CleanupInterval), true
	}
}
func (c *Correlator) cleanupOwner(domain clockdomain.Domain, owner *ReplayOwner, now time.Time) {
	for key := range c.states {
		if key.Domain == domain && key.Owner == owner {
			c.expireKey(key, now)
		}
	}
	clock := c.clock(domain, owner)
	if clock.suppressed && !now.Before(clock.globalUntil) {
		clock.suppressed = false
	}
}

// Cleanup advances only the legacy Live clock. Explicit replay owners use AdvanceDomain.
func (c *Correlator) Cleanup() { c.AdvanceDomain(clockdomain.Live, c.config.Now()) }

// Close releases state and permanently prevents new inherited associations.
func (c *Correlator) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for c.owners != nil {
		o := c.owners
		c.owners = o.next
		addCounters(&c.retiredCounters, o.counters)
		o.retired = true
		o.clearOwnership()
		o.prev = nil
		o.next = nil
	}
	c.ownerBytes = 0
	c.states = make(map[transactionKey]*transactionState)
	c.mapPeak = 0
	c.stats.Candidates = 0
	c.stats.CandidateBytes = 0
	c.stats.RetainedBytes = 0
	c.stats.SuppressionKeys = 0
}
func (c *Correlator) Stats() CorrelatorStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	for _, counters := range c.counters {
		addCounters(&s, counters)
	}
	addCounters(&s, c.retiredCounters)
	for owner := c.owners; owner != nil; owner = owner.next {
		addCounters(&s, owner.counters)
		s.GlobalSuppressed = s.GlobalSuppressed || owner.clock.suppressed
	}
	s.GlobalSuppressed = s.GlobalSuppressed || c.closed
	for _, clock := range c.clocks {
		s.GlobalSuppressed = s.GlobalSuppressed || clock.suppressed
	}
	return s
}

// Own string backing too: a tiny substring may otherwise retain an arbitrarily
// large caller buffer despite fitting the configured logical byte budget.
func ownScope(s CaptureScope) CaptureScope {
	s.OriginNodeID = strings.Clone(s.OriginNodeID)
	s.SourceID = strings.Clone(s.SourceID)
	s.OperatorScope = strings.Clone(s.OperatorScope)
	s.ProfileRevision = strings.Clone(s.ProfileRevision)
	return s
}
func ownReferences(refs []AttributionReference) []AttributionReference {
	result := cloneReferences(refs)
	for i := range result {
		r := &result[i]
		r.CriterionGroupID = strings.Clone(r.CriterionGroupID)
		r.TaskID = strings.Clone(r.TaskID)
		r.Scope = ownScope(r.Scope)
		for j := range r.Criteria {
			p := &r.Criteria[j]
			p.FilterID = strings.Clone(p.FilterID)
			p.TargetKind = strings.Clone(p.TargetKind)
		}
	}
	return result
}

// DomainStats returns only cumulative counters for one capture epoch. Shared
// resource gauges are deliberately absent; Stats is their sole aggregate view.
func (c *Correlator) DomainStats(domain clockdomain.Domain) CorrelatorStats {
	if !nativeClockDomain(domain) {
		return CorrelatorStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.counters[domain]
	if domain == clockdomain.Replay {
		addCounters(&s, c.retiredCounters)
		for o := c.owners; o != nil; o = o.next {
			addCounters(&s, o.counters)
		}
	}
	return s
}

func addCounters(s *CorrelatorStats, counters CorrelatorStats) {
	s.MatchedRequests += counters.MatchedRequests
	s.StaleReferences += counters.StaleReferences
	s.Requests += counters.Requests
	s.Retransmissions += counters.Retransmissions
	s.Unique += counters.Unique
	s.Missing += counters.Missing
	s.Ambiguous += counters.Ambiguous
	s.Expired += counters.Expired
	s.Incompatible += counters.Incompatible
	s.CapacitySuppressed += counters.CapacitySuppressed
	s.Collisions += counters.Collisions
	s.Expirations += counters.Expirations
	s.CapacityLosses += counters.CapacityLosses
}

// RADIUS has its own byte-accounted ReplayOwner API. The legacy Domain methods
// intentionally retain their two native clock slots; generic runtime tokens do
// not bypass that owner's admission/retirement contract.
func nativeClockDomain(domain clockdomain.Domain) bool {
	return domain == clockdomain.Live || domain == clockdomain.Replay
}
