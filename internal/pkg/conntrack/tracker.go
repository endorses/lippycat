// Package conntrack provides bounded, direction-aware connection accounting.
package conntrack

import (
	"bytes"
	"fmt"
	"hash/maphash"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
)

const defaultShards = 64

// Config controls tracker scale and expiry behavior.
type Config struct {
	MaxFlows        int
	IdleTimeout     time.Duration
	HalfOpenTimeout time.Duration
	Shards          int
}

// Observation is the accounting information available for one IP packet.
type Observation struct {
	ClockDomain clockdomain.Domain
	// IdentityScopeKnown opts into canonical identity ownership. A known zero
	// scope remains separate from legacy observations and other supplied scopes.
	IdentityScope      flowid.Scope
	IdentityScopeKnown bool
	// TimestampKnown distinguishes explicitly supplied Go-zero from legacy missing time.
	TimestampKnown bool
	// RetentionTime, when supplied, governs flow and UDP inventory request retention.
	// The envelope supplies first/last timestamps and orders the physical inventory proof.
	RetentionTime         *time.Time
	Envelope              events.Envelope
	IPBytes, PayloadBytes uint64
	PhysicalRecords       *PhysicalRecords
	Service               string
	TCP                   *TCPFlags
	// AnalysisScope distinguishes capture/producer epochs before delivery
	// identity is assigned. InventoryEligible requires complete, in-order wire
	// input; ordinary accounting remains available for ineligible observations.
	AnalysisScope     string
	InventoryEligible bool
	UDP               *UDPEvidence
}

// PhysicalRecords accounts for a verified group in a single logical UDP
// observation. Inventory and activity use the logical observation time.
type PhysicalRecords struct {
	TimeRangeKnown bool
	Count          uint64
	First, Last    time.Time
}

// TCPFlags is the TCP control information used by the state machine.
// SequenceValid is set only for wire-decoded headers. Legacy flag-only callers
// retain ordinary connection accounting but cannot prove inventory evidence.
type TCPFlags struct {
	SYN, ACK, FIN, RST       bool
	Sequence, Acknowledgment uint32
	SequenceValid            bool
}

// Stats snapshots counters and current canonical identity ownership.
type Stats struct {
	Depth, Capacity                  int
	IdentityGroups                   int
	Observations, Expired, Evictions uint64
}

type trackerKey struct {
	ClockDomain        clockdomain.Domain
	IdentityScope      flowid.Scope
	IdentityScopeKnown bool
	AnalysisScope      string
	Flow               flowid.Key
	NodeID             string
	CaptureSource      string
	InterfaceName      string
	InterfaceIndex     uint32
	InputFile          string
}
type direction uint8

const (
	origin direction = iota
	responder
)

type flow struct {
	identityBound                      bool
	inventory                          *inventoryProof
	key                                trackerKey
	touch                              uint64
	env                                events.Envelope
	orig                               events.FlowTuple
	first, last, lastActivity          time.Time
	origPkts, origIP, origPayload      uint64
	respPkts, respIP, respPayload      uint64
	service                            string
	partial                            bool
	seenOrig, seenResp                 bool
	synOrig, synResp, established      bool
	finOrig, finResp, rstOrig, rstResp bool
	history                            []byte
}

type shard struct {
	sync.Mutex
	flows map[trackerKey]*flow
}
type Tracker struct {
	// New physical rows serialize their admission/eviction, while existing
	// rows retain independent shard updates. Identity locks never acquire shards.
	admissionMu                      sync.Mutex
	identityMu                       sync.Mutex
	identities                       map[identityKey]*identityGroup
	cfg                              Config
	seed                             maphash.Seed
	touches                          atomic.Uint64
	shards                           []shard
	depth                            atomic.Int64
	observations, expired, evictions atomic.Uint64
}

func New(cfg Config) (*Tracker, error) {
	if cfg.MaxFlows <= 0 {
		return nil, fmt.Errorf("connection tracker flow cap must be positive")
	}
	if cfg.IdleTimeout <= 0 || cfg.HalfOpenTimeout <= 0 {
		return nil, fmt.Errorf("connection tracker timeouts must be positive")
	}
	if cfg.Shards <= 0 {
		cfg.Shards = defaultShards
	}
	t := &Tracker{cfg: cfg, seed: maphash.MakeSeed(), shards: make([]shard, cfg.Shards), identities: make(map[identityKey]*identityGroup)}
	for i := range t.shards {
		t.shards[i].flows = make(map[trackerKey]*flow)
	}
	return t, nil
}

// Observe updates one flow and returns records evicted to preserve the hard cap.
func (t *Tracker) Observe(o Observation) ([]events.ConnEvent, error) {
	evicted, _, err := t.observe(o, false)
	return evicted, err
}

// ObserveWithInventory also returns a snapshot of proven inventory evidence.
// The snapshot is taken before capacity eviction and does not finalize the flow.
func (t *Tracker) ObserveWithInventory(o Observation) ([]events.ConnEvent, *events.ConnEvent, error) {
	return t.observe(o, o.InventoryEligible)
}

func (t *Tracker) observe(o Observation, inventory bool) ([]events.ConnEvent, *events.ConnEvent, error) {
	if !o.ClockDomain.ValidRetention() {
		return nil, nil, fmt.Errorf("invalid clock domain")
	}
	key, err := flowid.Normalize(o.Envelope.Flow)
	if err != nil {
		return nil, nil, err
	}
	if !o.IdentityScopeKnown && o.IdentityScope != (flowid.Scope{}) {
		return nil, nil, fmt.Errorf("connection identity scope is unavailable")
	}
	if o.IdentityScopeKnown && (o.Envelope.UID == "" || o.Envelope.CommunityID == "") {
		return nil, nil, fmt.Errorf("canonical connection identity requires UID and Community ID")
	}
	now := o.Envelope.Timestamp
	if now.IsZero() && !o.TimestampKnown {
		now = time.Now()
	}
	touch := t.nextTouch()
	t.observations.Add(1)
	tk := trackerKeyForEnvelope(key, o.Envelope, o.AnalysisScope)
	tk.ClockDomain = o.ClockDomain
	tk.IdentityScope, tk.IdentityScopeKnown = o.IdentityScope, o.IdentityScopeKnown
	s := t.shardFor(tk)
	s.Lock()
	if s.flows[tk] == nil {
		s.Unlock()
		t.admissionMu.Lock()
		defer t.admissionMu.Unlock()
		s.Lock()
	}
	f := s.flows[tk]
	created := f == nil
	// New historical rows keep their record age. In-window packets on an
	// existing flow count as activity at the pass frontier even when packets
	// arrive out of order. Summary timestamps still describe the originals.
	if o.RetentionTime != nil && (o.ClockDomain == clockdomain.Replay || o.ClockDomain.OwnedReplay()) &&
		(created || !now.Add(t.timeoutFor(f)).After(*o.RetentionTime)) {
		o.RetentionTime = nil
	}
	if f == nil {
		f = newFlow(tk, o, now)
		s.flows[tk] = f
		t.depth.Add(1)
		// Existing mirror groups attach before eviction, preserving their
		// identity while one physical row replaces another at capacity. New
		// groups defer attachment when the group cap is already full.
		t.bindIdentityLocked(f)
	} else {
		f.update(o, now)
	}
	activity := now
	if o.RetentionTime != nil {
		activity = *o.RetentionTime
	}
	if created || activity.After(f.lastActivity) {
		f.lastActivity = activity
	}
	if touch > f.touch {
		f.touch = touch
	}
	if f.inventory != nil {
		f.inventory.requestTimeout = t.cfg.IdleTimeout
	}
	var proof *events.ConnEvent
	if inventory {
		proof = f.inventoryObservation(now)
	}
	s.Unlock()
	if !created {
		return nil, proof, nil
	}
	var evicted []events.ConnEvent
	if int(t.depth.Load()) > t.cfg.MaxFlows {
		if ev, ok := t.evictOldest(); ok {
			t.evictions.Add(1)
			evicted = append(evicted, ev)
		}
	}
	s.Lock()
	if s.flows[tk] == f {
		t.bindIdentityLocked(f)
	}
	s.Unlock()
	return evicted, proof, nil
}

// SetService records a protocol service discovered after packet accounting,
// such as when an application message becomes recognizable only after TCP
// reassembly. It does not alter packet or byte counters.
func (t *Tracker) SetService(env events.Envelope, service string, scope ...string) error {
	return t.SetServiceDomain(env, service, clockdomain.Live, scope...)
}

// SetServiceDomain updates service within one clock domain.
func (t *Tracker) SetServiceDomain(env events.Envelope, service string, domain clockdomain.Domain, scope ...string) error {
	return t.setServiceDomain(env, service, domain, flowid.Scope{}, false, scope...)
}

// SetServiceDomainScoped labels only the opted-in physical summary with the
// supplied identity. A retired parser completion cannot label its successor.
func (t *Tracker) SetServiceDomainScoped(env events.Envelope, service string, domain clockdomain.Domain, identityScope flowid.Scope, scope ...string) error {
	return t.setServiceDomain(env, service, domain, identityScope, true, scope...)
}

func (t *Tracker) setServiceDomain(env events.Envelope, service string, domain clockdomain.Domain, identityScope flowid.Scope, known bool, scope ...string) error {
	if !domain.ValidRetention() {
		return fmt.Errorf("invalid clock domain")
	}
	if service == "" {
		return nil
	}
	key, err := flowid.Normalize(env.Flow)
	if err != nil {
		return err
	}
	tk := trackerKeyForEnvelope(key, env, scope...)
	tk.ClockDomain = domain
	tk.IdentityScope, tk.IdentityScopeKnown = identityScope, known
	s := t.shardFor(tk)
	s.Lock()
	if f := s.flows[tk]; f != nil && (!known || sameIdentity(env, f.env)) {
		f.service = service
	}
	s.Unlock()
	return nil
}

func trackerKeyForEnvelope(key flowid.Key, env events.Envelope, scope ...string) trackerKey {
	analysisScope := ""
	if len(scope) > 0 {
		analysisScope = scope[0]
	}
	return trackerKey{
		AnalysisScope:  analysisScope,
		Flow:           key,
		NodeID:         env.NodeID,
		CaptureSource:  env.Provenance.CaptureSource,
		InterfaceName:  env.Provenance.InterfaceName,
		InterfaceIndex: env.Provenance.InterfaceIndex,
		InputFile:      env.Provenance.InputFile,
	}
}

func newFlow(key trackerKey, o Observation, now time.Time) *flow {
	inventoryObservation := o
	if o.Envelope.Flow.Protocol == flowid.ProtocolTCP && o.TCP != nil && o.TCP.SYN && o.TCP.ACK {
		o.Envelope.Flow.SourceAddress, o.Envelope.Flow.DestinationAddress = o.Envelope.Flow.DestinationAddress, o.Envelope.Flow.SourceAddress
		o.Envelope.Flow.SourcePort, o.Envelope.Flow.DestinationPort = o.Envelope.Flow.DestinationPort, o.Envelope.Flow.SourcePort
	}
	f := &flow{key: key, env: o.Envelope, orig: o.Envelope.Flow, first: now, last: now, service: o.Service}
	if o.PhysicalRecords != nil && o.PhysicalRecords.TimeRangeKnown {
		f.first, f.last = o.PhysicalRecords.First, o.PhysicalRecords.Last
	}
	// A TCP flow first seen without an initial SYN is explicitly partial.
	if o.Envelope.Flow.Protocol == flowid.ProtocolTCP && (o.TCP == nil || !o.TCP.SYN || o.TCP.ACK) {
		f.partial = true
	}
	if o.Envelope.CaptureScope == events.CaptureScopeFiltered {
		f.partial = true
	}
	// Preserve legacy accounting orientation while proving inventory against
	// the actual packet direction, including a first-observed SYN/ACK.
	o.InventoryEligible = false
	f.update(o, now)
	f.observeInventory(inventoryObservation, now)
	return f
}

func (f *flow) update(o Observation, now time.Time) {
	f.observeInventory(o, now)
	d := origin
	if o.Envelope.Flow.SourceAddress != f.orig.SourceAddress || o.Envelope.Flow.SourcePort != f.orig.SourcePort {
		d = responder
	}
	count, first, last := uint64(1), now, now
	if o.PhysicalRecords != nil {
		count = o.PhysicalRecords.Count
		if o.PhysicalRecords.TimeRangeKnown {
			first, last = o.PhysicalRecords.First, o.PhysicalRecords.Last
		} else {
			// Retain the logical observation time when an exact range is unavailable.
			f.partial = true
		}
	}
	if first.Before(f.first) {
		f.first = first
	}
	if last.After(f.last) {
		f.last = last
	}
	if o.Service != "" {
		f.service = o.Service
	}
	if d == origin {
		f.seenOrig = true
		f.origPkts += count
		f.origIP += o.IPBytes
		f.origPayload += o.PayloadBytes
	} else {
		f.seenResp = true
		f.respPkts += count
		f.respIP += o.IPBytes
		f.respPayload += o.PayloadBytes
	}
	if o.TCP == nil {
		return
	}
	flags := o.TCP
	if flags.SYN {
		if d == origin {
			f.synOrig = true
		} else {
			f.synResp = true
		}
		if flags.ACK && d == responder {
			f.addHistory(d, 'H', 'h')
		} else {
			f.addHistory(d, 'S', 's')
		}
	}
	if flags.SYN && flags.ACK && d == responder {
		f.established = true
	}
	if flags.ACK && !flags.SYN {
		f.addHistory(d, 'A', 'a')
	}
	if o.PayloadBytes > 0 {
		f.addHistory(d, 'D', 'd')
	}
	if flags.FIN {
		if d == origin {
			f.finOrig = true
		} else {
			f.finResp = true
		}
		f.addHistory(d, 'F', 'f')
	}
	if flags.RST {
		if d == origin {
			f.rstOrig = true
		} else {
			f.rstResp = true
		}
		f.addHistory(d, 'R', 'r')
	}
}

func (f *flow) addHistory(d direction, upper, lower byte) {
	b := upper
	if d == responder {
		b = lower
	}
	if len(f.history) == 0 || f.history[len(f.history)-1] != b {
		f.history = append(f.history, b)
	}
}

func (t *Tracker) Expire(now time.Time) []events.ConnEvent {
	return t.ExpireDomain(now, clockdomain.Live)
}

// ExpireDomain ages only one clock domain; aggregate admission remains shared.
func (t *Tracker) ExpireDomain(now time.Time, domain clockdomain.Domain) []events.ConnEvent {
	if !domain.ValidRetention() {
		return nil
	}
	return t.ExpireDomains(clockdomain.Frontier{Domain: domain, Now: now})
}

func (t *Tracker) timeoutFor(f *flow) time.Duration {
	if f.orig.Protocol == flowid.ProtocolTCP && !f.established {
		return t.cfg.HalfOpenTimeout
	}
	return t.cfg.IdleTimeout
}

// ExpireDomains performs one sweep over the shared table.
func (t *Tracker) ExpireDomains(frontiers ...clockdomain.Frontier) []events.ConnEvent {
	var out []events.ConnEvent
	for i := range t.shards {
		s := &t.shards[i]
		s.Lock()
		for k, f := range s.flows {
			now, applies := clockdomain.TimeFor(k.ClockDomain, frontiers)
			if !applies {
				continue
			}
			if !f.lastActivity.Add(t.timeoutFor(f)).After(now) {
				out = append(out, f.event())
				t.releaseIdentityLocked(f)
				delete(s.flows, k)
				t.depth.Add(-1)
				t.expired.Add(1)
			}
		}
		s.Unlock()
	}
	sortConnEvents(out)
	return out
}

// Close emits every remaining flow. The tracker is empty when it returns.
func (t *Tracker) Close() []events.ConnEvent { return t.closeMatching(nil) }

// CloseDomain emits and retires only one domain. Close still retires all domains.
func (t *Tracker) CloseDomain(domain clockdomain.Domain) []events.ConnEvent {
	if !domain.ValidRetention() {
		return nil
	}
	return t.closeMatching(&domain)
}
func (t *Tracker) closeMatching(domain *clockdomain.Domain) []events.ConnEvent {
	var out []events.ConnEvent
	for i := range t.shards {
		s := &t.shards[i]
		s.Lock()
		for k, f := range s.flows {
			if domain != nil && k.ClockDomain != *domain {
				continue
			}
			out = append(out, f.event())
			t.releaseIdentityLocked(f)
			delete(s.flows, k)
			t.depth.Add(-1)
		}
		s.Unlock()
	}
	sortConnEvents(out)
	return out
}

func sortConnEvents(out []events.ConnEvent) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].AnalysisScope != out[j].AnalysisScope {
			return out[i].AnalysisScope < out[j].AnalysisScope
		}
		a, b := out[i].Envelope(), out[j].Envelope()
		if a.NodeID != b.NodeID {
			return a.NodeID < b.NodeID
		}
		if a.Flow != b.Flow {
			return flowTupleLess(a.Flow, b.Flow)
		}
		if sourceProvenanceLess(a.Provenance, b.Provenance) {
			return true
		}
		if sourceProvenanceLess(b.Provenance, a.Provenance) {
			return false
		}
		if a.UID != b.UID {
			return a.UID < b.UID
		}
		return a.CommunityID < b.CommunityID
	})
}

// sourceProvenanceLess compares the source fields used in tracker identity.
// Processor hops do not distinguish flows and therefore do not affect ordering.
func sourceProvenanceLess(a, b events.SourceProvenance) bool {
	if a.CaptureSource != b.CaptureSource {
		return a.CaptureSource < b.CaptureSource
	}
	if a.InterfaceName != b.InterfaceName {
		return a.InterfaceName < b.InterfaceName
	}
	if a.InterfaceIndex != b.InterfaceIndex {
		return a.InterfaceIndex < b.InterfaceIndex
	}
	return a.InputFile < b.InputFile
}

func flowTupleLess(a, b events.FlowTuple) bool {
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	if cmp := a.SourceAddress.Compare(b.SourceAddress); cmp != 0 {
		return cmp < 0
	}
	if cmp := a.DestinationAddress.Compare(b.DestinationAddress); cmp != 0 {
		return cmp < 0
	}
	if a.SourcePort != b.SourcePort {
		return a.SourcePort < b.SourcePort
	}
	return a.DestinationPort < b.DestinationPort
}

func trackerKeyLess(a, b trackerKey) bool {
	if a.ClockDomain != b.ClockDomain {
		return a.ClockDomain < b.ClockDomain
	}
	if a.IdentityScopeKnown != b.IdentityScopeKnown {
		return !a.IdentityScopeKnown
	}
	if a.IdentityScope != b.IdentityScope {
		return bytes.Compare(a.IdentityScope[:], b.IdentityScope[:]) < 0
	}
	if a.AnalysisScope != b.AnalysisScope {
		return a.AnalysisScope < b.AnalysisScope
	}
	if a.NodeID != b.NodeID {
		return a.NodeID < b.NodeID
	}
	if a.Flow.Protocol != b.Flow.Protocol {
		return a.Flow.Protocol < b.Flow.Protocol
	}
	if cmp := a.Flow.Address1.Compare(b.Flow.Address1); cmp != 0 {
		return cmp < 0
	}
	if cmp := a.Flow.Address2.Compare(b.Flow.Address2); cmp != 0 {
		return cmp < 0
	}
	if a.Flow.Port1 != b.Flow.Port1 {
		return a.Flow.Port1 < b.Flow.Port1
	}
	if a.Flow.Port2 != b.Flow.Port2 {
		return a.Flow.Port2 < b.Flow.Port2
	}
	return sourceProvenanceLess(
		events.SourceProvenance{CaptureSource: a.CaptureSource, InterfaceName: a.InterfaceName, InterfaceIndex: a.InterfaceIndex, InputFile: a.InputFile},
		events.SourceProvenance{CaptureSource: b.CaptureSource, InterfaceName: b.InterfaceName, InterfaceIndex: b.InterfaceIndex, InputFile: b.InputFile},
	)
}

func (f *flow) event() events.ConnEvent {
	env := f.env
	env.Timestamp = f.first
	env.Flow = f.orig
	env.Partial = env.Partial || f.partial || !f.seenResp
	e := events.NewConnEvent(env)
	e.AnalysisScope = f.key.AnalysisScope
	e.Evidence = f.inventory.evidence()
	e.Service = f.service
	e.Duration = f.last.Sub(f.first)
	e.OriginBytes = f.origPayload
	e.ResponseBytes = f.respPayload
	e.OriginPackets = f.origPkts
	e.OriginIPBytes = f.origIP
	e.ResponsePackets = f.respPkts
	e.ResponseIPBytes = f.respIP
	e.State = f.state()
	if !env.Partial {
		e.History = string(f.history)
	}
	return e
}

func (f *flow) state() string {
	if f.orig.Protocol != flowid.ProtocolTCP {
		if f.seenResp {
			return "SF"
		}
		return "S0"
	}
	if f.synOrig && f.rstResp && !f.established {
		return "REJ"
	}
	if f.synOrig && !f.synResp {
		if f.finOrig {
			return "SH"
		}
		return "S0"
	}
	if f.established {
		if f.rstOrig {
			return "RSTO"
		}
		if f.rstResp {
			return "RSTR"
		}
		if f.finOrig && f.finResp {
			return "SF"
		}
		return "S1"
	}
	if f.synResp && f.finResp && !f.seenOrig {
		return "SHR"
	}
	return "OTH"
}

func (t *Tracker) shardFor(k trackerKey) *shard {
	var h maphash.Hash
	h.SetSeed(t.seed)
	h.WriteString(k.ClockDomain.Prefix())
	if k.IdentityScopeKnown {
		h.WriteByte(1)
		h.Write(k.IdentityScope[:])
	} else {
		h.WriteByte(0)
	}
	h.WriteString(k.NodeID)
	h.WriteString(k.AnalysisScope)
	h.WriteByte(k.Flow.Protocol)
	h.Write(k.Flow.Address1.AsSlice())
	h.Write(k.Flow.Address2.AsSlice())
	var p [4]byte
	p[0] = byte(k.Flow.Port1 >> 8)
	p[1] = byte(k.Flow.Port1)
	p[2] = byte(k.Flow.Port2 >> 8)
	p[3] = byte(k.Flow.Port2)
	h.Write(p[:])
	return &t.shards[h.Sum64()%uint64(len(t.shards))]
}

// nextTouch saturates instead of wrapping logical recency. Once saturated,
// deterministic key ordering resolves equal ordinals; resource bounds remain
// enforced and no wall/capture timestamp is compared across clock domains.
func (t *Tracker) nextTouch() uint64 {
	for {
		previous := t.touches.Load()
		if previous == ^uint64(0) {
			return previous
		}
		if t.touches.CompareAndSwap(previous, previous+1) {
			return previous + 1
		}
	}
}

func (t *Tracker) evictOldest() (events.ConnEvent, bool) {
	type choice struct {
		key   trackerKey
		at    time.Time
		touch uint64
		shard *shard
		found bool
	}
	choices := make(map[clockdomain.Domain]*choice)
	for i := range t.shards {
		s := &t.shards[i]
		s.Lock()
		for _, f := range s.flows {
			c := choices[f.key.ClockDomain]
			if c == nil {
				c = &choice{}
				choices[f.key.ClockDomain] = c
			}
			if !c.found || f.lastActivity.Before(c.at) || (f.lastActivity.Equal(c.at) && trackerKeyLess(f.key, c.key)) {
				*c = choice{key: f.key, at: f.lastActivity, touch: f.touch, shard: s, found: true}
			}
		}
		s.Unlock()
	}
	var candidate choice
	for _, c := range choices {
		if c.found && (!candidate.found || c.touch < candidate.touch || (c.touch == candidate.touch && trackerKeyLess(c.key, candidate.key))) {
			candidate = *c
		}
	}
	if !candidate.found {
		return events.ConnEvent{}, false
	}
	candidate.shard.Lock()
	f, ok := candidate.shard.flows[candidate.key]
	var event events.ConnEvent
	if ok {
		event = f.event()
		t.releaseIdentityLocked(f)
		delete(candidate.shard.flows, candidate.key)
		t.depth.Add(-1)
	}
	candidate.shard.Unlock()
	if !ok {
		return t.evictOldest()
	}
	return event, true
}

func (t *Tracker) Stats() Stats {
	t.identityMu.Lock()
	groups := len(t.identities)
	t.identityMu.Unlock()
	return Stats{Depth: int(t.depth.Load()), Capacity: t.cfg.MaxFlows, IdentityGroups: groups, Observations: t.observations.Load(), Expired: t.expired.Load(), Evictions: t.evictions.Load()}
}
