package mediaadmission

import (
	"container/list"
	"crypto/rand"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/sip"
)

// DialogKey deliberately includes a lifetime and transaction identity. The SIP
// adapter chooses a validated key; the store never guesses a relationship from
// Call-ID alone or promotes a different fork. Keys contain no SIP payload.
type DialogKey struct {
	Domain     DomainID
	Session    uint64
	Generation uint64
	CallID     string
	FromTag    string
	ToTag      string
	Branch     string
	CSeq       uint64
	CSeqMethod string
	ViaChain   sip.ViaChain
	// Message role prevents an answer from overwriting its offer's derivation.
	ResponseCode                        int
	DescriptorOnly                      bool
	CSeqValid                           bool
	SDPDigest                           [32]byte
	ReliableResponse                    bool
	ReliableEvidence                    bool
	RSeq                                uint32
	RAckValid                           bool
	RAckRSeq                            uint32
	RAckCSeq                            uint32
	HeaderConflict                      bool
	CSeqConflict                        bool
	CSeqBoundsValid                     bool
	CSeqMaximum                         uint64
	LifetimeSession, LifetimeGeneration uint64
	CapturedAtUnixNano                  int64
	// Observation eligibility survives delayed consumption and guard expiry.
	ReplayRejected           bool
	ReplayReceiptMissing     bool
	ReplayPressureGeneration uint64
}

type MetadataStats struct {
	CounterEpoch                                       string
	CountersSaturated                                  bool
	ReplayContexts, ReplayBytes                        int
	SelectedContexts, SelectedBytes, SelectedEndpoints int
	SelectedRejected                                   uint64
	Dialogs                                            int
	Endpoints                                          int
	Bytes                                              int
	Evicted                                            uint64
	Expired                                            uint64
	Rejected                                           uint64
	PromotionMisses                                    uint64
	Promotions                                         uint64
}

// SelectedDerivationUsage charges the separate, session-wide selected-context
// pool. It shares configured limits with pending metadata, not retained entries.
type SelectedDerivationUsage struct{ Contexts, Bytes, Endpoints int }

// ReserveReplayGuards accounts a separate process-wide pool, shared by domain
// bridges. Retirement history must never take capacity from live derivations.
func (s *MetadataStore) ReserveReplayGuards(old, next SelectedDerivationUsage) error {
	return s.reserveReplay(old, next, false)
}

// ReserveReplayOverflow uses the reserved identity-history share of the same
// aggregate replay budget, never an additional pool. Both entry types charge
// 128 bytes. With fewer than two entries there is no overflow reserve.
func (s *MetadataStore) ReserveReplayOverflow(old, next SelectedDerivationUsage) error {
	return s.reserveReplay(old, next, true)
}

func (s *MetadataStore) reserveReplay(old, next SelectedDerivationUsage, overflow bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	usage := &s.replayExact
	if overflow {
		usage = &s.replayOverflow
	}
	if old.Contexts < 0 || old.Bytes < 0 || next.Contexts < 0 || next.Bytes < 0 || old.Contexts > usage.Contexts || old.Bytes > usage.Bytes {
		return errors.New("invalid replay guard reservation")
	}
	entries := min(s.config.ReplayGuardCapacity, s.config.ReplayGuardBytes/128)
	reserve := 0
	if entries >= 2 {
		reserve = max(1, entries/4)
	}
	limit := entries - reserve
	if overflow {
		limit = reserve
	}
	classContexts, classBytes := usage.Contexts-old.Contexts+next.Contexts, usage.Bytes-old.Bytes+next.Bytes
	contexts := s.stats.ReplayContexts - old.Contexts + next.Contexts
	bytes := s.stats.ReplayBytes - old.Bytes + next.Bytes
	if classContexts > limit || classBytes > limit*128 || contexts > s.config.ReplayGuardCapacity || bytes > s.config.ReplayGuardBytes {
		return ErrCapacity
	}
	usage.Contexts, usage.Bytes = classContexts, classBytes
	s.stats.ReplayContexts, s.stats.ReplayBytes = contexts, bytes
	return nil
}

// ReserveSelectedDerivation atomically replaces one context's resource charge.
// Bridges in different domains share this store and therefore these limits.
func (s *MetadataStore) ReserveSelectedDerivation(old, next SelectedDerivationUsage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old.Contexts < 0 || old.Bytes < 0 || old.Endpoints < 0 || next.Contexts < 0 || next.Bytes < 0 || next.Endpoints < 0 || old.Contexts > s.stats.SelectedContexts || old.Bytes > s.stats.SelectedBytes || old.Endpoints > s.stats.SelectedEndpoints {
		return errors.New("invalid selected derivation reservation")
	}
	contexts := s.stats.SelectedContexts - old.Contexts + next.Contexts
	bytes := s.stats.SelectedBytes - old.Bytes + next.Bytes
	endpoints := s.stats.SelectedEndpoints - old.Endpoints + next.Endpoints
	if contexts > s.config.PendingDialogCapacity || bytes > s.config.PendingBytes || endpoints > s.config.PendingEndpointCapacity {
		s.addCounter(&s.stats.SelectedRejected, 1)
		return ErrCapacity
	}
	s.stats.SelectedContexts, s.stats.SelectedBytes, s.stats.SelectedEndpoints = contexts, bytes, endpoints
	return nil
}

type metadataEntry struct {
	complete  bool
	key       DialogKey
	endpoints map[EndpointKey]struct{}
	updated   time.Time
	bytes     int
}

type pendingCall struct {
	Domain  DomainID
	Session uint64
	CallID  string
}

type MetadataRecord struct {
	Complete  bool
	Key       DialogKey
	Endpoints []EndpointKey
}

type MetadataStore struct {
	replayExact, replayOverflow SelectedDerivationUsage
	byCall                      map[pendingCall]map[DialogKey]struct{}
	mu                          sync.Mutex
	config                      Config
	entries                     map[DialogKey]*list.Element
	oldest                      *list.List
	stats                       MetadataStats
}

func NewMetadataStore(config Config) (*MetadataStore, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return &MetadataStore{config: config, entries: make(map[DialogKey]*list.Element), byCall: make(map[pendingCall]map[DialogKey]struct{}), oldest: list.New(), stats: MetadataStats{CounterEpoch: rand.Text()}}, nil
}

// addCounter requires mu. Diagnostic saturation never changes the exact
// resource charges, identity indexes, or admission decisions beside it.
func (s *MetadataStore) addCounter(counter *uint64, count uint64) {
	next, overflow := counterutil.Sum(*counter, count)
	*counter = next
	s.stats.CountersSaturated = s.stats.CountersSaturated || overflow
}

// metadataBytes is a conservative accounting charge including key strings,
// retained endpoint/map storage, and per-entry/list overhead. It bounds charged
// retained state; the Go allocator's runtime bookkeeping is not an RSS guarantee.
func metadataBytes(key DialogKey, endpoints int) int {
	return 416 + len(key.CallID) + len(key.FromTag) + len(key.ToTag) + len(key.Branch) + len(key.CSeqMethod) + endpoints*128
}

func (s *MetadataStore) Observe(key DialogKey, endpoints []EndpointKey, now time.Time) error {
	return s.ObserveDerived(key, endpoints, true, now)
}

// ObserveDerived retains bounded derivation completeness even when no safe
// endpoint exists. A zero-endpoint complete record is intentional empty media;
// an incomplete record remains unknown rather than disappearing.
func (s *MetadataStore) ObserveDerived(key DialogKey, endpoints []EndpointKey, complete bool, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key.CallID == "" || key.Session == 0 || key.Generation == 0 || now.IsZero() {
		s.addCounter(&s.stats.Rejected, 1)
		return errors.New("invalid pending SDP identity or time")
	}
	// Bound input copying even if one malicious SIP message supplies many keys.
	if len(endpoints) > s.config.MaxEndpointsPerOwner {
		s.addCounter(&s.stats.Rejected, 1)
		return ErrCapacity
	}
	normalized := make(map[EndpointKey]struct{}, len(endpoints))
	for _, ep := range endpoints {
		if ep.Domain != key.Domain {
			s.addCounter(&s.stats.Rejected, 1)
			return ErrUnknownDomain
		}
		if err := ep.Validate(); err != nil {
			s.addCounter(&s.stats.Rejected, 1)
			return err
		}
		normalized[ep] = struct{}{}
	}
	existing := s.entries[key]
	if existing != nil {
		old := existing.Value.(*metadataEntry)
		if now.Sub(old.updated) >= s.config.PendingTTL {
			s.remove(existing)
			s.addCounter(&s.stats.Expired, 1)
			existing = nil
		} else {
			// Conflicting or incomplete copies of one transaction/body cannot
			// be repaired by overwriting their completeness with a retransmit.
			identical := len(normalized) == len(old.endpoints)
			for ep := range old.endpoints {
				if _, exists := normalized[ep]; !exists {
					identical = false
				}
				normalized[ep] = struct{}{}
			}
			complete = complete && old.complete && identical
			// Out-of-order captures must not rewind expiry or break list ordering.
			if now.Before(old.updated) {
				now = old.updated
			}
		}
	}
	cost := metadataBytes(key, len(normalized))
	if len(normalized) > s.config.MaxEndpointsPerOwner || len(normalized) > s.config.PendingEndpointCapacity || cost > s.config.PendingBytes {
		s.addCounter(&s.stats.Rejected, 1)
		return ErrCapacity
	}
	// Remove the previous value only after validating the complete replacement.
	if existing != nil {
		s.remove(existing)
	}
	s.expire(now, s.config.ExpirationBatch)
	for len(s.entries) >= s.config.PendingDialogCapacity || s.stats.Endpoints+len(normalized) > s.config.PendingEndpointCapacity || s.stats.Bytes+cost > s.config.PendingBytes {
		oldest := s.oldest.Front()
		if oldest == nil {
			s.addCounter(&s.stats.Rejected, 1)
			return ErrCapacity
		}
		s.remove(oldest)
		s.addCounter(&s.stats.Evicted, 1)
	}
	entry := &metadataEntry{complete: complete, key: key, endpoints: normalized, updated: now, bytes: cost}
	// Calls normally arrive in monotonic wall-clock order. Enforce the ordering
	// when a caller replays out-of-order capture timestamps as well.
	if newest := s.oldest.Back(); newest != nil && now.Before(newest.Value.(*metadataEntry).updated) {
		entry.updated = newest.Value.(*metadataEntry).updated
	}
	s.entries[key] = s.oldest.PushBack(entry)
	indexKey := pendingCall{key.Domain, key.Session, key.CallID}
	if s.byCall[indexKey] == nil {
		s.byCall[indexKey] = make(map[DialogKey]struct{})
	}
	s.byCall[indexKey][key] = struct{}{}
	s.stats.Endpoints += len(normalized)
	s.stats.Bytes += cost
	return nil
}

func (s *MetadataStore) remove(element *list.Element) {
	entry := element.Value.(*metadataEntry)
	delete(s.entries, entry.key)
	indexKey := pendingCall{entry.key.Domain, entry.key.Session, entry.key.CallID}
	delete(s.byCall[indexKey], entry.key)
	if len(s.byCall[indexKey]) == 0 {
		delete(s.byCall, indexKey)
	}
	s.oldest.Remove(element)
	s.stats.Endpoints -= len(entry.endpoints)
	s.stats.Bytes -= entry.bytes
}
func (s *MetadataStore) lookup(key DialogKey, now time.Time) (*list.Element, bool) {
	element := s.entries[key]
	if element == nil {
		return nil, false
	}
	if now.Sub(element.Value.(*metadataEntry).updated) >= s.config.PendingTTL {
		s.remove(element)
		s.addCounter(&s.stats.Expired, 1)
		return nil, false
	}
	return element, true
}
func copyEndpoints(entry *metadataEntry) []EndpointKey {
	result := make([]EndpointKey, 0, len(entry.endpoints))
	for ep := range entry.endpoints {
		result = append(result, ep)
	}
	return result
}
func (s *MetadataStore) Peek(key DialogKey, now time.Time) ([]EndpointKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	element, ok := s.lookup(key, now)
	if !ok {
		return nil, false
	}
	return copyEndpoints(element.Value.(*metadataEntry)), true
}
func (s *MetadataStore) Take(key DialogKey, now time.Time) ([]EndpointKey, bool) {
	r, ok := s.TakeRecord(key, now)
	return r.Endpoints, ok
}

func (s *MetadataStore) TakeRecord(key DialogKey, now time.Time) (MetadataRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	element, ok := s.lookup(key, now)
	if !ok {
		s.addCounter(&s.stats.PromotionMisses, 1)
		return MetadataRecord{}, false
	}
	entry := element.Value.(*metadataEntry)
	result := MetadataRecord{Key: key, Complete: entry.complete, Endpoints: copyEndpoints(entry)}
	s.remove(element)
	s.addCounter(&s.stats.Promotions, 1)
	return result, true
}
func (s *MetadataStore) Delete(key DialogKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if element := s.entries[key]; element != nil {
		s.remove(element)
	}
}
func (s *MetadataStore) expire(now time.Time, limit int) int {
	n := 0
	for n < limit {
		element := s.oldest.Front()
		if element == nil || now.Sub(element.Value.(*metadataEntry).updated) < s.config.PendingTTL {
			break
		}
		s.remove(element)
		s.addCounter(&s.stats.Expired, 1)
		n++
	}
	return n
}

// Expire bounds each sweep. Lookup never returns an expired record even when a
// prior sweep hit its work limit; additional sweeps reclaim the remaining state.
func (s *MetadataStore) Expire(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expire(now, s.config.ExpirationBatch)
}
func (s *MetadataStore) Stats() MetadataStats {
	if s == nil {
		return MetadataStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	out.Dialogs = len(s.entries)
	return out
}
func (s *MetadataStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = make(map[DialogKey]*list.Element)
	s.byCall = make(map[pendingCall]map[DialogKey]struct{})
	s.oldest.Init()
	s.stats.Endpoints = 0
	s.stats.Bytes = 0
}

// Candidates returns owned metadata for one call in one observation session.
// The index and result are bounded by PendingDialogCapacity; expired candidates
// are never returned even when background expiry has not reached them.
func (s *MetadataStore) Candidates(domain DomainID, session uint64, callID string, now time.Time) []MetadataRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := s.byCall[pendingCall{domain, session, callID}]
	result := make([]MetadataRecord, 0, len(keys))
	for key := range keys {
		element, ok := s.lookup(key, now)
		if ok {
			result = append(result, MetadataRecord{Complete: element.Value.(*metadataEntry).complete, Key: key, Endpoints: copyEndpoints(element.Value.(*metadataEntry))})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key.Generation < result[j].Key.Generation })
	return result
}
