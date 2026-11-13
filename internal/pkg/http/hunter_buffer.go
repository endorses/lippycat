//go:build hunter || tap || all

package http

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
)

// HunterBufferConfig contains explicit existing runtime limits. There are no
// implicit resource defaults. Content bounds each session's graph/proof state;
// MaxBytes also covers raw originals and their capture metadata across sessions.
type HunterBufferConfig struct {
	MaxBytes                                              uint64
	MaxPackets, MaxSessions, MaxContentBytes, MaxBodySize int
}
type HunterSessionKey struct {
	Scope            observationscope.Scope
	Prefix           observationscope.Scope
	Flow             string
	PolicyGeneration uint64
}
type HTTPOriginalID uint64
type HTTPOriginalRange struct {
	Direction  int
	Begin, End int64
}
type HTTPOwnerID struct {
	Direction   int
	HeaderBegin int64
}
type HunterBufferStats struct {
	RetainedBytes, RetainedRawBytes, RetainedMetadataBytes     uint64
	RetainedPackets, ActiveSessions, LeasedPackets, Admissions int
	AbortedSessions, DroppedPackets                            uint64
}
type HunterBufferStore struct {
	mu                   sync.Mutex
	cfg                  HunterBufferConfig
	provider             HTTPSelectionProvider
	sessions             *HunterBufferSession
	stats                HunterBufferStats
	closed               bool
	next                 uint64
	ordered              bool
	orderHead, orderTail *hunterOriginal
}
type HunterBufferSession struct {
	store                                     *HunterBufferStore
	publicationOwner                          *hunterHTTPConnection
	publicationEnded                          bool
	publicationActive                         int
	publicationQueued                         int
	independentOnly                           bool
	operation                                 sync.Mutex
	key                                       HunterSessionKey
	next                                      *HunterBufferSession
	id                                        uint64
	base                                      uint64
	content                                   int
	admissions, workers, leases, reservations int
	jobs                                      int
	ended, failed, finalized, registered      bool
	head, tail, live                          *hunterOriginal
	spans                                     [2]*hunterSpan
	owners                                    *hunterOwner
	retired                                   [2]int64
	releaseRequested                          [2]int64
	stopped                                   [2]bool
	stopAt                                    [2]int64
	nextOriginal                              uint64
	unreportedAbortLoss                       uint64
}
type hunterSnapshot struct {
	value      HTTPSelectionSnapshot
	size, refs int
}
type hunterOriginal struct {
	id                               HTTPOriginalID
	info                             capture.PacketInfo
	snapshot                         *hunterSnapshot
	bytes                            uint64
	raw                              int
	payload                          int
	payloadData                      []byte
	rangeValue                       HTTPOriginalRange
	mapped, leased                   bool
	independent, sent, packetCharged bool
	independentSelected              bool
	unavailable                      bool
	covered                          int64
	edges                            *hunterEdge
	next, liveNext                   *hunterOriginal
	orderNext, orderPrev             *hunterOriginal
	session                          *HunterBufferSession
	orderQueued                      bool
	pendingLease                     *HunterOriginalLease
}

func NewHunterBufferStore(cfg HunterBufferConfig, provider HTTPSelectionProvider) (*HunterBufferStore, error) {
	if cfg.MaxBytes == 0 || cfg.MaxPackets <= 0 || cfg.MaxSessions <= 0 || cfg.MaxContentBytes <= 0 || cfg.MaxBodySize < 0 || provider == nil {
		return nil, fmt.Errorf("invalid HTTP hunter buffer configuration")
	}
	if _, ok := provider.(HTTPGroupedSelectionProvider); !ok {
		return nil, fmt.Errorf("HTTP grouped selection provider required")
	}
	if _, ok := provider.(HTTPGroupedSelectionBudgetProvider); !ok {
		return nil, fmt.Errorf("HTTP grouped selection budget required")
	}
	if _, ok := provider.(HTTPSnapshotSelectionBudgetProvider); !ok {
		return nil, fmt.Errorf("HTTP snapshot selection budget required")
	}
	return &HunterBufferStore{cfg: cfg, provider: provider}, nil
}
func (s *HunterBufferStore) Stats() HunterBufferStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := s.stats
	result.RetainedMetadataBytes = result.RetainedBytes - result.RetainedRawBytes
	return result
}
func (s *HunterBufferStore) valid(session *HunterBufferSession) bool {
	return session != nil && session.store == s && session.registered
}
func (s *HunterBufferStore) reserve(session *HunterBufferSession, n uint64, content int) bool {
	if content < 0 || n > math.MaxUint64-s.stats.RetainedBytes || s.stats.RetainedBytes+n > s.cfg.MaxBytes || content > s.cfg.MaxContentBytes-session.content {
		return false
	}
	s.stats.RetainedBytes += n
	session.content += content
	return true
}
func (s *HunterBufferStore) release(session *HunterBufferSession, n uint64, content int) {
	if n > s.stats.RetainedBytes || content < 0 || content > session.content {
		panic("HTTP buffer accounting mismatch")
	}
	s.stats.RetainedBytes -= n
	session.content -= content
}
func (s *HunterBufferStore) Open(key HunterSessionKey) *HunterBufferSession {
	text := key.Scope.RetainedTextBytes() + key.Prefix.RetainedTextBytes()
	if text < 0 || len(key.Flow) > s.cfg.MaxContentBytes {
		return nil
	}
	base := uint64(unsafe.Sizeof(HunterBufferSession{})) + uint64(len(key.Flow)) + uint64(text)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stats.ActiveSessions >= s.cfg.MaxSessions || s.next == math.MaxUint64 || base > s.cfg.MaxBytes-s.stats.RetainedBytes {
		return nil
	}
	s.stats.RetainedBytes += base
	s.stats.ActiveSessions++
	s.next++
	session := &HunterBufferSession{store: s, key: HunterSessionKey{Scope: key.Scope, Prefix: key.Prefix, Flow: strings.Clone(key.Flow), PolicyGeneration: key.PolicyGeneration}, base: base, id: s.next, registered: true, next: s.sessions}
	s.sessions = session
	return session
}
func (session *HunterBufferSession) Key() HunterSessionKey {
	if session == nil {
		return HunterSessionKey{}
	}
	return session.key
}
func (session *HunterBufferSession) ID() uint64 {
	if session == nil {
		return 0
	}
	return session.id
}
func (s *HunterBufferStore) WorkerStart(session *HunterBufferSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || session.failed || session.ended || session.workers == math.MaxInt {
		return false
	}
	session.workers++
	return true
}
func (s *HunterBufferStore) WorkerDone(session *HunterBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || session.workers == 0 {
		return
	}
	session.workers--
	if session.ended && session.workers == 0 {
		s.finish(session)
	}
	s.retire(session)
}
func (s *HunterBufferStore) Buffer(session *HunterBufferSession, info capture.PacketInfo) (HTTPOriginalID, error) {
	if session == nil || info.Packet == nil {
		return 0, fmt.Errorf("HTTP original unavailable")
	}
	metadata, ok := httpOriginalMetadataSize(info)
	if !ok {
		return 0, fmt.Errorf("unsupported HTTP original capture metadata")
	}
	raw := len(info.Packet.Data())
	const record = int(unsafe.Sizeof(hunterOriginal{}))
	const box = int(unsafe.Sizeof(hunterSnapshot{}))
	if metadata > math.MaxUint64-uint64(record+box) || uint64(raw) > math.MaxUint64-metadata-uint64(record+box) {
		return 0, fmt.Errorf("HTTP original size overflow")
	}
	base := uint64(raw) + metadata + uint64(record+box)
	session.operation.Lock()
	defer session.operation.Unlock()
	s.mu.Lock()
	if !s.valid(session) || s.closed || session.failed || session.ended || session.nextOriginal == math.MaxUint64 || s.stats.RetainedPackets >= s.cfg.MaxPackets || !s.reserve(session, base, record+box) {
		s.mu.Unlock()
		return 0, fmt.Errorf("HTTP original reservation refused")
	}
	session.admissions++
	s.stats.Admissions++
	s.stats.RetainedPackets++
	s.stats.RetainedRawBytes += uint64(raw)
	available := min(s.cfg.MaxContentBytes-session.content, int(min(uint64(math.MaxInt), s.cfg.MaxBytes-s.stats.RetainedBytes)))
	s.mu.Unlock()
	budget, err := s.provider.(HTTPSnapshotSelectionBudgetProvider).HTTPSnapshotSelectionBudget(info, available)
	reserved := 0
	if err == nil && budget >= 0 && budget <= available {
		s.mu.Lock()
		if s.valid(session) && !session.failed && !s.closed && s.reserve(session, uint64(budget), budget) {
			reserved = budget
		} else {
			err = fmt.Errorf("HTTP snapshot reservation refused")
		}
		s.mu.Unlock()
	} else {
		err = fmt.Errorf("invalid HTTP snapshot budget")
	}
	var snapshot HTTPSelectionSnapshot
	actual := 0
	if err == nil {
		snapshot, err = s.provider.SnapshotHTTPSelection(info, budget)
		if err == nil {
			if snapshot == nil {
				err = fmt.Errorf("HTTP snapshot unavailable")
			} else {
				actual = snapshot.Bytes()
				if actual < 0 || actual > budget {
					err = fmt.Errorf("HTTP snapshot exceeded reservation")
				}
			}
		}
	}
	var owned capture.PacketInfo
	var payload []byte
	if err == nil {
		current, valid := httpOriginalMetadataSize(info)
		if !valid || current > metadata || len(info.Packet.Data()) != raw {
			err = fmt.Errorf("HTTP original changed during admission")
		} else {
			var copied bool
			owned, copied = cloneHTTPOriginal(info, uint64(raw)+metadata, metadata)
			if !copied {
				err = fmt.Errorf("HTTP original metadata changed during clone")
			} else {
				tcp, ok := owned.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
				if !ok {
					err = fmt.Errorf("HTTP original is not decodable TCP")
				} else {
					payload = tcp.Payload
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session.admissions--
	s.stats.Admissions--
	if err != nil || session.failed || session.ended || session.finalized || s.closed {
		s.release(session, base+uint64(reserved), record+box+reserved)
		s.stats.RetainedPackets--
		s.stats.RetainedRawBytes -= uint64(raw)
		s.stats.DroppedPackets++
		s.abort(session)
		s.retire(session)
		if err == nil {
			err = fmt.Errorf("HTTP original owner terminated")
		}
		return 0, err
	}
	s.release(session, uint64(reserved-actual), reserved-actual)
	session.nextOriginal++
	r := &hunterOriginal{id: HTTPOriginalID(session.nextOriginal), info: owned, snapshot: &hunterSnapshot{value: snapshot, size: actual, refs: 1}, packetCharged: true, bytes: uint64(raw) + metadata + uint64(record), raw: raw, payload: len(payload), payloadData: payload, liveNext: session.live}
	session.live = r
	if s.ordered {
		r.session, r.orderQueued, r.orderPrev = session, true, s.orderTail
		session.publicationQueued++
		if s.orderTail == nil {
			s.orderHead = r
		} else {
			s.orderTail.orderNext = r
		}
		s.orderTail = r
	}
	if session.tail == nil {
		session.head = r
	} else {
		session.tail.next = r
	}
	session.tail = r
	return r.id, nil
}
func (s *HunterBufferStore) snapshotRef(box *hunterSnapshot) {
	if box != nil {
		box.refs++
	}
}
func (s *HunterBufferStore) snapshotRelease(session *HunterBufferSession, box *hunterSnapshot) {
	if box == nil {
		return
	}
	box.refs--
	if box.refs == 0 {
		s.release(session, uint64(box.size+int(unsafe.Sizeof(hunterSnapshot{}))), box.size+int(unsafe.Sizeof(hunterSnapshot{})))
		box.value = nil
	}
}
func (s *HunterBufferStore) drop(session *HunterBufferSession, r *hunterOriginal) {
	at := &session.live
	for *at != nil && *at != r {
		at = &(*at).liveNext
	}
	if *at == nil {
		return
	}
	*at = r.liveNext
	s.removePublication(r)
	s.release(session, r.bytes, int(unsafe.Sizeof(hunterOriginal{})))
	if r.packetCharged {
		s.stats.RetainedPackets--
		s.stats.RetainedRawBytes -= uint64(r.raw)
		r.packetCharged = false
	}
	s.snapshotRelease(session, r.snapshot)
	for e := r.edges; e != nil; e = e.next {
		e.owner.refs--
		s.release(session, uint64(unsafe.Sizeof(hunterEdge{})), int(unsafe.Sizeof(hunterEdge{})))
	}
	r.info = capture.PacketInfo{}
	r.payloadData = nil
	r.snapshot = nil
	r.edges = nil
	r.pendingLease = nil
	s.collectOwners(session)
}
func (s *HunterBufferStore) pop(session *HunterBufferSession) *hunterOriginal {
	r := session.head
	if r != nil {
		session.head = r.next
		r.next = nil
		if session.head == nil {
			session.tail = nil
		}
	}
	return r
}
func (s *HunterBufferStore) abort(session *HunterBufferSession) {
	if !s.valid(session) {
		return
	}
	if !session.failed {
		session.failed = true
		for r := session.live; r != nil; r = r.liveNext {
			if r.packetCharged && !r.independentSelected {
				session.unreportedAbortLoss++
			}
		}
		s.stats.AbortedSessions++
	}
	if session.jobs > 0 {
		return
	}
	for session.head != nil {
		r := s.pop(session)
		s.stats.DroppedPackets++
		s.drop(session, r)
	}
	for r := session.live; r != nil; {
		next := r.liveNext
		if r.sent {
			s.drop(session, r)
		}
		r = next
	}
	s.closeHistory(session)
}
func (s *HunterBufferStore) Abort(session *HunterBufferSession) {
	s.AbortCount(session)
}

// AbortCount fences a generation and reports its newly invalidated originals.
// Already released independent contribution records are not packets lost here.
func (s *HunterBufferStore) AbortCount(session *HunterBufferSession) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.abort(session)
	var count uint64
	if s.valid(session) {
		count = session.unreportedAbortLoss
		session.unreportedAbortLoss = 0
	}
	s.retire(session)
	return count
}
func (s *HunterBufferStore) End(session *HunterBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) {
		return
	}
	session.ended = true
	if session.workers == 0 {
		s.finish(session)
	}
	s.retire(session)
}
func (s *HunterBufferStore) finish(session *HunterBufferSession) {
	if session.finalized || session.jobs > 0 {
		return
	}
	session.finalized = true
	at := &session.head
	for *at != nil {
		r := *at
		if !session.independentOnly && r.payload != 0 && !s.originalReady(r) {
			*at = r.next
			r.next = nil
			s.stats.DroppedPackets++
			s.drop(session, r)
		} else {
			at = &r.next
		}
	}
	for r := session.live; r != nil; {
		next := r.liveNext
		if r.sent {
			s.drop(session, r)
		}
		r = next
	}
	session.tail = nil
	for r := session.head; r != nil; r = r.next {
		session.tail = r
	}
	s.closeHistory(session)
}
func (s *HunterBufferStore) retire(session *HunterBufferSession) {
	if !s.valid(session) || !(session.ended || session.failed || s.closed) || session.workers != 0 || session.admissions != 0 || session.jobs != 0 || session.leases != 0 || session.reservations != 0 || session.head != nil || session.live != nil || session.owners != nil {
		return
	}
	at := &s.sessions
	for *at != nil && *at != session {
		at = &(*at).next
	}
	if *at == nil {
		return
	}
	*at = session.next
	session.next = nil
	session.registered = false
	s.release(session, session.base, 0)
	session.base = 0
	s.stats.ActiveSessions--
}
func (s *HunterBufferStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for session := s.sessions; session != nil; {
		next := session.next
		session.ended = true
		s.abort(session)
		s.retire(session)
		session = next
	}
}

// HunterMetadataReservation pins a bounded framer/control allocation. Its
// methods are public lock-owning operations and must not run under store.mu.
type HunterMetadataReservation struct {
	store    *HunterBufferStore
	session  *HunterBufferSession
	bytes    int
	released bool
}

func (s *HunterBufferStore) ReserveMetadata(session *HunterBufferSession, n int) (*HunterMetadataReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	const descriptor = int(unsafe.Sizeof(HunterMetadataReservation{}))
	if !s.valid(session) || session.failed || s.closed || n < 0 || n > math.MaxInt-descriptor || !s.reserve(session, uint64(n+descriptor), n+descriptor) {
		return nil, fmt.Errorf("HTTP metadata reservation refused")
	}
	session.reservations++
	return &HunterMetadataReservation{store: s, session: session, bytes: n + descriptor}, nil
}
func (q *HunterMetadataReservation) Grow(n int) bool {
	if q == nil {
		return false
	}
	s := q.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.released || q.session.failed || s.closed || n < 0 || n > math.MaxInt-q.bytes || !s.reserve(q.session, uint64(n), n) {
		return false
	}
	q.bytes += n
	return true
}
func (q *HunterMetadataReservation) Shrink(n int) bool {
	if q == nil {
		return false
	}
	s := q.store
	s.mu.Lock()
	defer s.mu.Unlock()
	const descriptor = int(unsafe.Sizeof(HunterMetadataReservation{}))
	if q.released || n < 0 || n > q.bytes-descriptor {
		return false
	}
	q.bytes -= n
	s.release(q.session, uint64(n), n)
	return true
}
func (q *HunterMetadataReservation) Release() {
	if q == nil {
		return
	}
	s := q.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.released {
		return
	}
	q.released = true
	s.release(q.session, uint64(q.bytes), q.bytes)
	q.bytes = 0
	q.session.reservations--
	s.retire(q.session)
}

// Global native workspace/pages share the same aggregate allowance as sessions.
func (s *HunterBufferStore) reserveGlobal(n uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || n > s.cfg.MaxBytes-s.stats.RetainedBytes {
		return false
	}
	s.stats.RetainedBytes += n
	return true
}
func (s *HunterBufferStore) releaseGlobal(n uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.stats.RetainedBytes {
		panic("HTTP global reservation over-release")
	}
	s.stats.RetainedBytes -= n
}
