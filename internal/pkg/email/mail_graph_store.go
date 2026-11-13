//go:build hunter || tap || all

package email

import (
	"fmt"
	"math"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// mailGraphStoreQuota is exclusively called with store.mu held. Unlike the
// public metadata reservation it cannot re-enter the store or invoke callbacks.
type mailGraphStoreQuota struct {
	store    *MailBufferStore
	session  *MailBufferSession
	bytes    int
	released bool
}

func (q *mailGraphStoreQuota) Grow(n int) bool {
	s, session := q.store, q.session
	if q.released || s.closed || !s.ownsLocked(session) || session.failed || session.ended && session.workers == 0 && session.leases == 0 || n < 0 || n > math.MaxInt-q.bytes || !s.metadataFitsLocked(session, n) {
		return false
	}
	s.chargeMetadataLocked(session, n)
	q.bytes += n
	return true
}
func (q *mailGraphStoreQuota) Shrink(n int) bool {
	if q.released || n < 0 || n > q.bytes {
		return false
	}
	q.store.releaseMetadataLocked(q.session, n)
	q.bytes -= n
	return true
}
func (q *mailGraphStoreQuota) Release() {
	if q.released {
		return
	}
	q.released = true
	q.store.releaseMetadataLocked(q.session, q.bytes)
	q.bytes = 0
	q.session.metadataReservations--
	// The caller handles retirement after finishing its operation. Retiring here
	// could clear the original queue while a lease is being constructed.
}
func sessionMailGraph(session *MailBufferSession) *mailOwnershipGraph {
	if session == nil {
		return nil
	}
	return session.graph
}
func (s *MailBufferStore) enableGraph(session *MailBufferSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ownsLocked(session) || s.closed || session.failed || session.ended {
		return fmt.Errorf("mail graph owner unavailable")
	}
	if sessionMailGraph(session) != nil {
		return nil
	}
	if session.metadataReservations == math.MaxInt {
		return fmt.Errorf("mail graph reservation exhaustion")
	}
	const quotaBytes = int(unsafe.Sizeof(mailGraphStoreQuota{}))
	if !s.metadataFitsLocked(session, quotaBytes) {
		return fmt.Errorf("mail graph quota descriptor reservation refused")
	}
	s.chargeMetadataLocked(session, quotaBytes)
	q := &mailGraphStoreQuota{store: s, session: session, bytes: quotaBytes}
	g, err := newMailOwnershipGraph(q, s.cfg.MaxContentBytes)
	if err != nil {
		s.releaseMetadataLocked(session, q.bytes)
		return err
	}
	session.metadataReservations++
	session.graph = g
	return nil
}

// registerGraphQueued borrows originals and snapshots already owned by the
// store. Mapping must be a pure operation over immutable native coordinates.
// Unknown mapping stops the queue prefix, preserving capture order.
func (s *MailBufferStore) registerGraphQueued(session *MailBufferSession, mapping func(capture.PacketInfo) (int, int64, int64, bool)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registerGraphQueuedLocked(session, mapping)
}
func (s *MailBufferStore) registerGraphQueuedLocked(session *MailBufferSession, mapping func(capture.PacketInfo) (int, int64, int64, bool)) error {
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || g == nil || g.closed || mapping == nil {
		return fmt.Errorf("mail graph registration unavailable")
	}
	for i, info := range session.packets {
		found := false
		for r := g.head; r != nil; r = r.next {
			if r.info.Packet == info.Packet {
				found = true
				break
			}
		}
		if found {
			continue
		}
		direction, begin, end, known := mapping(info)
		if !known {
			break
		}
		if _, err := g.registerOriginal(info, session.selections[i], direction, begin, end); err != nil {
			return err
		}
	}
	return nil
}

// assignGraphOwnership consumes a frozen native view. Only native-proven server
// DATA_END ranges may use reference-only reply binding. The
// caller must explicitly permit that binding; stream offsets alone are not proof.
func (s *MailBufferStore) assignGraphOwnership(session *MailBufferSession, view *smtpOwnershipSnapshot, nativeReplies bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assignGraphOwnershipLocked(session, view, nativeReplies)
}
func (s *MailBufferStore) assignGraphOwnershipLocked(session *MailBufferSession, view *smtpOwnershipSnapshot, nativeReplies bool) error {
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || g == nil || g.closed || view == nil {
		return fmt.Errorf("mail graph classification unavailable")
	}
	for r := g.head; r != nil; r = r.next {
		if r.covered < view.retired[r.direction] {
			if err := g.replayRetainedPrefix(mailOriginalRef{graph: g, record: r, id: r.id}, min(r.end, view.retired[r.direction])); err != nil {
				return err
			}
		}
		for _, v := range view.ranges[r.direction] {
			if v.end <= r.covered {
				continue
			}
			if v.begin > r.covered || r.covered == r.end {
				break
			}
			v.begin = r.covered
			v.end = min(v.end, r.end)
			ref := mailOriginalRef{graph: g, record: r, id: r.id}
			var err error
			owner := g.owner(v.transaction)
			abandonedReply := r.direction == 1 && v.kind == smtpOwnershipTransaction && owner != nil && owner.resolved && owner.verdict == mailOwnerUnavailable
			if nativeReplies && (v.reply || abandonedReply) {
				err = g.assignReplyRange(ref, v)
			} else {
				err = g.assignRange(ref, v)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *MailBufferStore) resolveGraphOwner(session *MailBufferSession, id int64, metadata *types.EmailMetadata, verdict mailOwnerVerdict) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || g == nil {
		return fmt.Errorf("mail graph completion unavailable")
	}
	return g.resolveOwner(id, metadata, verdict)
}
func (s *MailBufferStore) closeGraphOwnersThrough(session *MailBufferSession, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || g == nil {
		return fmt.Errorf("mail graph closure unavailable")
	}
	// Native and parser snapshots may arrive out of order. A stale closure
	// cannot reopen history and contributes no new fact.
	if id >= 0 && g.closureKnown && id <= g.closedThrough {
		return nil
	}
	return g.closeOwnersThrough(id)
}
func (s *MailBufferStore) closeGraph(session *MailBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := sessionMailGraph(session); s.ownsLocked(session) && g != nil {
		g.close()
		if s.publicationOwner != nil {
			s.dropQueuedLocked(session, false)
		}
		s.retireLocked(session)
	}
}

// A store graph lease keeps both graph summaries and the single retained raw
// original alive through publication. Neither lease may be released separately.
type mailStoreGraphLease struct {
	raw   *MailBufferLease
	graph *mailGraphLease
	once  sync.Once
	bytes int
}

func (s *MailBufferStore) acquireGraphReady(session *MailBufferSession, independentAllowed bool, independentBranch ...bool) (*mailStoreGraphLease, error) {
	force := len(independentBranch) > 0 && independentBranch[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || g == nil {
		return nil, nil
	}
	if g.head == nil {
		return nil, nil
	}
	if session.leases == math.MaxInt {
		return nil, fmt.Errorf("mail graph store lease exhaustion")
	}
	if len(session.packets) == 0 || session.packets[0].Packet != g.head.info.Packet {
		return nil, fmt.Errorf("mail graph original queue mismatch")
	}
	if g.head.covered != g.head.end {
		return nil, nil
	}
	for e := g.head.edges; e != nil; e = e.next {
		if !force && !e.owner.resolved {
			return nil, nil
		}
	}
	const bridgeBytes = int(unsafe.Sizeof(mailStoreGraphLease{})) + int(unsafe.Sizeof(MailBufferLease{})) + int(unsafe.Sizeof(capture.PacketInfo{})) + int(unsafe.Sizeof(MailSelectionSnapshot(nil)))
	if !g.charge(bridgeBytes) {
		return nil, fmt.Errorf("mail graph store lease reservation refused")
	}
	graph, err := g.acquireReady(independentAllowed, force)
	if err != nil || graph == nil {
		g.uncharge(bridgeBytes)
		return nil, err
	}
	info, selection, _ := graph.packet()
	n := selection.Bytes()
	metadataBytes := mailOriginalMetadataBytes(info.Packet)
	bytes := mailOriginalBytes(info.Packet) + uint64(n)
	// Transfer the queued ownership without copying packet data or selection.
	raw := &MailBufferLease{store: s, session: session, packets: []capture.PacketInfo{info}, selections: []MailSelectionSnapshot{selection}, bytes: bytes, metadataBytes: metadataBytes, selectionBytes: n}
	session.packets[0] = capture.PacketInfo{}
	session.packets = session.packets[1:]
	session.selections[0] = nil
	session.selections = session.selections[1:]
	// No graph lease aliases these arrays: its singleton bridge is separately
	// reserved. Any retained tail still pins the full original allocation.
	if len(session.packets) == 0 {
		s.releaseQueueBackingLocked(session)
	}
	session.queuedBytes -= bytes
	session.queuedMetadataBytes -= metadataBytes
	session.queuedSelectionBytes -= n
	session.leases++
	s.stats.InFlightPackets++
	s.stats.InFlightBytes += bytes
	s.stats.InFlightSelectionBytes += uint64(n)
	return &mailStoreGraphLease{raw: raw, graph: graph, bytes: bridgeBytes}, nil
}
func (l *mailStoreGraphLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		s := l.raw.store
		s.mu.Lock()
		l.graph.graph.uncharge(l.bytes)
		l.graph.release()
		s.retireLocked(l.raw.session)
		s.mu.Unlock()
		// Release takes the same lock. It also drops the final raw owner pin.
		l.raw.Release()
	})
}

// syncGraphOwnership registers and classifies one frozen native observation in
// a single critical section, before a parser may resolve any owner.
func (s *MailBufferStore) syncGraphOwnership(session *MailBufferSession, mapping func(capture.PacketInfo) (int, int64, int64, bool), view *smtpOwnershipSnapshot, nativeReplies bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.registerGraphQueuedLocked(session, mapping); err != nil {
		return err
	}
	return s.assignGraphOwnershipLocked(session, view, nativeReplies)
}

// A separately reserved independent snapshot cannot retain uncharged candidates
// when native abort concurrently drops the queued original and its snapshot.
type mailGraphIndependentSnapshot struct {
	snapshot    MailSelectionSnapshot
	reservation *MailMetadataReservation
}

func (b *mailGraphIndependentSnapshot) Release() {
	if b != nil {
		b.reservation.Release()
	}
}
func (s *MailBufferStore) copyGraphIndependentSnapshot(session *MailBufferSession) (*mailGraphIndependentSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || s.closed || session.failed || g == nil || g.closed || g.head == nil || g.head.covered != g.head.end {
		return nil, nil
	}
	independent, ok := g.head.snapshot.(MailIndependentSnapshot)
	if !ok {
		return nil, fmt.Errorf("mail packet snapshot cannot copy independent evidence")
	}
	size := independent.IndependentSnapshotSize()
	const descriptors = int(unsafe.Sizeof(mailGraphIndependentSnapshot{})) + int(unsafe.Sizeof(MailMetadataReservation{}))
	if size < 0 || size > math.MaxInt-descriptors || session.metadataReservations == math.MaxInt || !s.metadataFitsLocked(session, size+descriptors) {
		return nil, fmt.Errorf("independent mail snapshot reservation refused")
	}
	total := size + descriptors
	s.chargeMetadataLocked(session, total)
	session.metadataReservations++
	reservation := &MailMetadataReservation{store: s, session: session, bytes: total}
	snapshot, err := independent.IndependentSnapshot(size)
	if err != nil || snapshot == nil || snapshot.Bytes() < 0 || snapshot.Bytes() > size {
		s.releaseMetadataLocked(session, total)
		session.metadataReservations--
		return nil, fmt.Errorf("invalid independent mail snapshot: %v", err)
	}
	return &mailGraphIndependentSnapshot{snapshot: snapshot, reservation: reservation}, nil
}

// abortGraphPublication includes a detached original which has not reached the
// producer. Transport-owned failures use the producer's accounting instead.
func (s *MailBufferStore) abortGraphPublication(lease *mailStoreGraphLease, reason string) {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	raw := lease.raw
	lost := uint64(0)
	for i, info := range raw.packets {
		if info.Packet != nil {
			alreadyLost := s.publicationLossCountedLocked(raw.session, info.Packet)
			s.discardPublicationLocked(raw.session, info.Packet)
			raw.packets[i] = capture.PacketInfo{}
			raw.selections[i] = nil
			if !alreadyLost {
				lost++
			}
		}
	}
	s.stats.LostPackets += lost
	s.abortLocked(raw.session, reason, &events)
	if len(events) > 0 {
		events[len(events)-1].packets += lost
	} else if lost > 0 {
		events = append(events, mailBufferLoss{reason: reason, packets: lost})
	}
}
