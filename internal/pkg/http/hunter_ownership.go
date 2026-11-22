//go:build hunter || tap || all

package http

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

var ErrHTTPOriginalUnavailable = errors.New("HTTP original mapping unavailable")

type hunterSpan struct {
	value HTTPOriginalRange
	owner *hunterOwner
	next  *hunterSpan
}
type hunterOwner struct {
	id                         HTTPOwnerID
	common                     *hunterSnapshot
	metadata                   *types.HTTPMetadata
	metadataBytes              int
	refs                       int
	resolved, accepted, closed bool
	next                       *hunterOwner
}
type hunterEdge struct {
	owner *hunterOwner
	next  *hunterEdge
}

func validHTTPRange(value HTTPOriginalRange) bool {
	return value.Direction >= 0 && value.Direction <= 1 && value.Begin >= 0 && value.End >= value.Begin
}
func (s *HunterBufferStore) owner(session *HunterBufferSession, id HTTPOwnerID) *hunterOwner {
	for o := session.owners; o != nil; o = o.next {
		if o.id == id {
			return o
		}
	}
	return nil
}
func (s *HunterBufferStore) original(session *HunterBufferSession, id HTTPOriginalID) *hunterOriginal {
	for r := session.live; r != nil; r = r.liveNext {
		if r.id == id {
			return r
		}
	}
	return nil
}
func (s *HunterBufferStore) collectOwners(session *HunterBufferSession) {
	at := &session.owners
	for *at != nil {
		o := *at
		if o.closed && o.refs == 0 {
			*at = o.next
			s.snapshotRelease(session, o.common)
			s.release(session, uint64(o.metadataBytes+int(unsafe.Sizeof(hunterOwner{}))), o.metadataBytes+int(unsafe.Sizeof(hunterOwner{})))
			o.common = nil
			o.metadata = nil
		} else {
			at = &o.next
		}
	}
}
func (s *HunterBufferStore) closeHistory(session *HunterBufferSession) {
	for i := range session.spans {
		for span := session.spans[i]; span != nil; span = span.next {
			s.release(session, uint64(unsafe.Sizeof(hunterSpan{})), int(unsafe.Sizeof(hunterSpan{})))
		}
		session.spans[i] = nil
	}
	for o := session.owners; o != nil; o = o.next {
		o.closed = true
	}
	s.collectOwners(session)
}

// intersect runs provider-owned immutable operations outside store.mu. The
// session job pin keeps every queued input charged if Abort/End races with it.
func (s *HunterBufferStore) intersect(session *HunterBufferSession, left, right *hunterSnapshot) (*hunterSnapshot, error) {
	bound := min(left.size, right.size)
	const descriptor = int(unsafe.Sizeof(hunterSnapshot{}))
	if bound > math.MaxInt-descriptor || !s.reserve(session, uint64(bound+descriptor), bound+descriptor) {
		return nil, fmt.Errorf("HTTP common selection reservation refused")
	}
	a, b := left.value, right.value
	session.jobs++
	s.mu.Unlock()
	result, err := a.Intersect(b, bound)
	actual := 0
	if err == nil {
		if result == nil {
			err = fmt.Errorf("HTTP common selection unavailable")
		} else {
			actual = result.Bytes()
			if actual < 0 || actual > bound {
				err = fmt.Errorf("HTTP common selection exceeded reservation")
			}
		}
	}
	s.mu.Lock()
	session.jobs--
	if err != nil || session.failed || s.closed {
		s.release(session, uint64(bound+descriptor), bound+descriptor)
		if err == nil {
			err = fmt.Errorf("HTTP common selection owner terminated")
		}
		return nil, err
	}
	s.release(session, uint64(bound-actual), bound-actual)
	return &hunterSnapshot{value: result, size: actual, refs: 1}, nil
}
func (s *HunterBufferStore) link(session *HunterBufferSession, r *hunterOriginal, o *hunterOwner) error {
	for edge := r.edges; edge != nil; edge = edge.next {
		if edge.owner == o {
			return nil
		}
	}
	const descriptor = int(unsafe.Sizeof(hunterEdge{}))
	if !s.reserve(session, uint64(descriptor), descriptor) {
		return fmt.Errorf("HTTP owner edge reservation refused")
	}
	left := o.common
	if left == nil {
		left = r.snapshot
	}
	common, err := s.intersect(session, left, r.snapshot)
	if err != nil {
		s.release(session, uint64(descriptor), descriptor)
		return err
	}
	old := o.common
	o.common = common
	s.snapshotRelease(session, old)
	r.edges = &hunterEdge{owner: o, next: r.edges}
	o.refs++
	return nil
}
func (s *HunterBufferStore) classify(session *HunterBufferSession, r *hunterOriginal) error {
	if !r.mapped || r.unavailable || r.leased && !r.independent {
		return nil
	}
	covered := r.rangeValue.Begin
	for span := session.spans[r.rangeValue.Direction]; span != nil; span = span.next {
		if span.value.End <= r.rangeValue.Begin {
			continue
		}
		if span.value.Begin >= r.rangeValue.End {
			break
		}
		if err := s.link(session, r, span.owner); err != nil {
			return err
		}
		if span.value.Begin <= covered {
			covered = max(covered, min(span.value.End, r.rangeValue.End))
		}
	}
	r.covered = covered
	return nil
}

// Register accepts only a checked native payload-to-logical mapping. A mapping
// cannot omit payload bytes or be revised after it supplied selecting authority.
func (s *HunterBufferStore) Register(session *HunterBufferSession, id HTTPOriginalID, value HTTPOriginalRange) error {
	if session == nil {
		return fmt.Errorf("HTTP graph owner unavailable")
	}
	session.operation.Lock()
	defer session.operation.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.afterMutation(session)
	if !s.valid(session) || session.failed || session.finalized || !validHTTPRange(value) {
		return fmt.Errorf("invalid HTTP original mapping")
	}
	r := s.original(session, id)
	if r == nil {
		return ErrHTTPOriginalUnavailable
	}
	if r.mapped {
		if r.rangeValue == value {
			return nil
		}
		return fmt.Errorf("HTTP original mapping changed")
	}
	if value.End-value.Begin != int64(r.payload) {
		return fmt.Errorf("HTTP payload mapping incomplete")
	}
	if value.Begin < session.retired[value.Direction] || session.stopped[value.Direction] && value.End > session.stopAt[value.Direction] {
		r.rangeValue = value
		r.mapped = true
		r.covered = value.Begin
		r.unavailable = true
		return ErrHTTPOriginalUnavailable
	}
	r.rangeValue = value
	r.mapped = true
	r.covered = value.Begin
	if err := s.classify(session, r); err != nil {
		s.abort(session)
		s.retire(session)
		return err
	}
	return nil
}

// Cover records disjoint completed-message ownership. Every original byte must
// receive such ownership before message-derived selection can publish it.
func (s *HunterBufferStore) Cover(session *HunterBufferSession, value HTTPOriginalRange, id HTTPOwnerID) error {
	if session == nil {
		return fmt.Errorf("HTTP graph owner unavailable")
	}
	session.operation.Lock()
	defer session.operation.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.afterMutation(session)
	if !s.valid(session) || session.failed || session.finalized || !validHTTPRange(value) || value.End == value.Begin || id.Direction != value.Direction || id.HeaderBegin < 0 || id.HeaderBegin > value.Begin || value.Begin < session.retired[value.Direction] {
		return fmt.Errorf("invalid HTTP owner coverage")
	}
	at := &session.spans[value.Direction]
	for *at != nil && (*at).value.Begin < value.Begin {
		at = &(*at).next
	}
	for span := session.spans[value.Direction]; span != nil; span = span.next {
		if value.Begin < span.value.End && value.End > span.value.Begin {
			if span.value == value && span.owner.id == id {
				return nil
			}
			return fmt.Errorf("conflicting HTTP owner coverage")
		}
	}
	o := s.owner(session, id)
	newOwner := o == nil
	bytes := int(unsafe.Sizeof(hunterSpan{}))
	if newOwner {
		bytes += int(unsafe.Sizeof(hunterOwner{}))
	}
	if !s.reserve(session, uint64(bytes), bytes) {
		s.abort(session)
		s.retire(session)
		return fmt.Errorf("HTTP graph coverage reservation refused")
	}
	if newOwner {
		o = &hunterOwner{id: id, next: session.owners}
		session.owners = o
	}
	*at = &hunterSpan{value: value, owner: o, next: *at}
	for r := session.live; r != nil; r = r.liveNext {
		if err := s.classify(session, r); err != nil {
			s.abort(session)
			s.retire(session)
			return err
		}
	}
	return nil
}
func httpMetadataText(m *types.HTTPMetadata) []*string {
	return []*string{&m.Type, &m.Method, &m.Path, &m.Version, &m.StatusReason, &m.Host, &m.Server, &m.ContentType, &m.UserAgent, &m.SessionID, &m.QueryString, &m.BodyPreview}
}
func httpMetadataSize(m *types.HTTPMetadata, bodyLimit int) (int, bool) {
	if m == nil || m.BodySize < 0 || len(m.BodyPreview) > bodyLimit {
		return 0, false
	}
	n := int(unsafe.Sizeof(types.HTTPMetadata{}))
	add := func(value int) bool {
		if value < 0 || value > math.MaxInt-n {
			return false
		}
		n += value
		return true
	}
	for _, text := range httpMetadataText(m) {
		if !add(len(*text)) {
			return 0, false
		}
	}
	// Bounded conservative map capacity and boxed key/value descriptors. Empty
	// maps carry no allocation. Strings are cloned separately below.
	if len(m.Headers) > 0 {
		const slot = 8*int(unsafe.Sizeof(uintptr(0))) + 2*int(unsafe.Sizeof(""))
		if len(m.Headers) > math.MaxInt/slot-8 || !add((len(m.Headers)+8)*slot) {
			return 0, false
		}
	}
	for key, value := range m.Headers {
		if !add(len(key)) || !add(len(value)) {
			return 0, false
		}
	}
	return n, true
}
func cloneHTTPMetadata(m *types.HTTPMetadata) *types.HTTPMetadata {
	copyValue := *m
	for _, text := range httpMetadataText(&copyValue) {
		*text = strings.Clone(*text)
	}
	if m.Headers != nil {
		copyValue.Headers = make(map[string]string, len(m.Headers))
		for k, v := range m.Headers {
			copyValue.Headers[strings.Clone(k)] = strings.Clone(v)
		}
	}
	return &copyValue
}
func (s *HunterBufferStore) Resolve(session *HunterBufferSession, id HTTPOwnerID, metadata *types.HTTPMetadata, accepted bool) error {
	if session == nil {
		return fmt.Errorf("HTTP graph owner unavailable")
	}
	session.operation.Lock()
	defer session.operation.Unlock()
	size := 0
	var valid bool
	if accepted {
		size, valid = httpMetadataSize(metadata, s.cfg.MaxBodySize)
		if !valid {
			return fmt.Errorf("invalid HTTP completed metadata")
		}
	}
	s.mu.Lock()
	if !s.valid(session) || session.failed || session.finalized {
		s.mu.Unlock()
		return fmt.Errorf("HTTP completion owner unavailable")
	}
	o := s.owner(session, id)
	if o == nil || o.resolved {
		s.mu.Unlock()
		return fmt.Errorf("HTTP completed owner missing or already resolved")
	}
	if !s.reserve(session, uint64(size), size) {
		s.abort(session)
		s.retire(session)
		s.mu.Unlock()
		return fmt.Errorf("HTTP completed metadata reservation refused")
	}
	session.jobs++
	s.mu.Unlock()
	var owned *types.HTTPMetadata
	if accepted {
		owned = cloneHTTPMetadata(metadata)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session.jobs--
	if session.failed || s.closed {
		s.release(session, uint64(size), size)
		s.abort(session)
		s.retire(session)
		return fmt.Errorf("HTTP completed owner terminated")
	}
	o.metadata = owned
	o.metadataBytes = size
	o.resolved = true
	o.accepted = accepted
	if session.ended && session.workers == 0 {
		s.finish(session)
	}
	return nil
}
func (s *HunterBufferStore) originalReady(r *hunterOriginal) bool {
	if !r.mapped || r.rangeValue.End == r.rangeValue.Begin || r.covered != r.rangeValue.End || r.edges == nil {
		return false
	}
	for e := r.edges; e != nil; e = e.next {
		if !e.owner.resolved || !e.owner.accepted || e.owner.common == nil {
			return false
		}
	}
	return true
}

// RetireOwnersThrough closes history only after the caller's native range
// closure. Later originals before that watermark are unavailable, never guessed.
func (s *HunterBufferStore) RetireOwnersThrough(session *HunterBufferSession, direction int, end int64) error {
	return s.RetireReleasedThrough(session, direction, end)
}

type HunterOriginalLease struct {
	once           sync.Once
	store          *HunterBufferStore
	session        *HunterBufferSession
	original       *hunterOriginal
	owners         []HTTPOwnerSelection
	common         []*hunterSnapshot
	selected       HTTPSelectedContribution
	bytes, content int
	independent    bool
}

func (l *HunterOriginalLease) Info() capture.PacketInfo {
	if l == nil {
		return capture.PacketInfo{}
	}
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	if l.original == nil {
		return capture.PacketInfo{}
	}
	return l.original.info
}
func (l *HunterOriginalLease) Selected() HTTPSelectedContribution {
	if l == nil {
		return HTTPSelectedContribution{}
	}
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	return l.selected
}

// Owners borrows immutable summaries until Release. Callers must not mutate it.
func (l *HunterOriginalLease) Owners() []HTTPOwnerSelection {
	if l == nil {
		return nil
	}
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	return l.owners
}
func (l *HunterOriginalLease) Valid() bool {
	if l == nil {
		return false
	}
	s := l.store
	s.mu.Lock()
	defer s.mu.Unlock()
	// Independent leases carry only original-local authority. A later HTTP
	// reconstruction failure cannot revoke that already selected raw packet.
	if !s.valid(l.session) || s.closed || l.original == nil {
		return false
	}
	return !l.session.failed || l.independent && len(l.owners) == 0 && l.original.independentSelected
}
func (l *HunterOriginalLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		s := l.store
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, box := range l.common {
			s.snapshotRelease(l.session, box)
		}
		s.release(l.session, uint64(l.bytes), l.content)
		if l.independent && l.original.payload > 0 && !l.session.failed && !l.session.finalized && (!l.original.mapped || !l.session.stopped[l.original.rangeValue.Direction]) {
			s.retainContribution(l.session, l.original)
		} else if l.session.jobs > 0 {
			l.original.leased = false
			l.original.sent = true
		} else {
			s.drop(l.session, l.original)
		}
		s.retireReleased(l.session)
		l.original = nil
		l.owners = nil
		l.common = nil
		l.selected = HTTPSelectedContribution{}
		l.session.leases--
		s.stats.LeasedPackets--
		s.retire(l.session)
	})
}
func (s *HunterBufferStore) AcquireReady(session *HunterBufferSession) (*HunterOriginalLease, error) {
	return s.acquire(session, false, 0)
}

// AcquireIndependent is only for an adapter without local positive HTTP
// selectors. It copies original-local evidence and cannot bypass known rejection.
func (s *HunterBufferStore) AcquireIndependent(session *HunterBufferSession) (*HunterOriginalLease, error) {
	return s.acquire(session, true, 0)
}

// AcquireIndependentID probes a particular original without allowing an earlier
// HTTP-only candidate to hide its independent IP/empty-policy evidence. The
// adapter must have no local positive HTTP selectors, as for AcquireIndependent.
func (s *HunterBufferStore) AcquireIndependentID(session *HunterBufferSession, id HTTPOriginalID) (*HunterOriginalLease, error) {
	if id == 0 {
		return nil, nil
	}
	return s.acquire(session, true, id)
}
func (s *HunterBufferStore) acquire(session *HunterBufferSession, independent bool, target HTTPOriginalID) (*HunterOriginalLease, error) {
	if session == nil {
		return nil, nil
	}
	session.operation.Lock()
	defer session.operation.Unlock()
	for {
		s.mu.Lock()
		if !s.valid(session) || session.failed || s.closed || session.head == nil {
			s.mu.Unlock()
			return nil, nil
		}
		r := session.head
		if target != 0 {
			for r != nil && r.id != target {
				r = r.next
			}
			if r == nil {
				s.mu.Unlock()
				return nil, nil
			}
		}
		if s.ordered && s.orderHead != r && !(independent && target != 0) {
			s.mu.Unlock()
			return nil, nil
		}
		rejected := false
		for e := r.edges; e != nil; e = e.next {
			if e.owner.resolved && !e.owner.accepted {
				rejected = true
			}
		}
		if rejected {
			s.removeQueued(session, r)
			s.stats.DroppedPackets++
			s.drop(session, r)
			s.retireReleased(session)
			s.retire(session)
			s.mu.Unlock()
			continue
		}
		if !independent && (r.unavailable || r.mapped && session.stopped[r.rangeValue.Direction] && r.rangeValue.End > session.stopAt[r.rangeValue.Direction]) {
			s.removeQueued(session, r)
			s.stats.DroppedPackets++
			s.drop(session, r)
			s.retireReleased(session)
			s.retire(session)
			s.mu.Unlock()
			continue
		}
		if !independent && !s.originalReady(r) {
			s.mu.Unlock()
			return nil, nil
		}
		count := 0
		if !independent {
			for e := r.edges; e != nil; e = e.next {
				count++
			}
		}
		const descriptor = int(unsafe.Sizeof(HunterOriginalLease{}))
		slot := int(unsafe.Sizeof(HTTPOwnerSelection{})) + int(unsafe.Sizeof((*hunterSnapshot)(nil)))
		if count > math.MaxInt/slot || count*slot > math.MaxInt-descriptor {
			s.abort(session)
			s.retire(session)
			s.mu.Unlock()
			return nil, fmt.Errorf("HTTP lease size overflow")
		}
		backing := descriptor + count*slot
		if !s.reserve(session, uint64(backing), backing) {
			s.abort(session)
			s.retire(session)
			s.mu.Unlock()
			return nil, fmt.Errorf("HTTP lease reservation refused")
		}
		s.removeQueued(session, r)
		r.leased = true
		r.independent = independent
		session.leases++
		s.stats.LeasedPackets++
		lease := &HunterOriginalLease{store: s, session: session, original: r, bytes: backing, content: backing, independent: independent}
		if count > 0 {
			lease.owners = make([]HTTPOwnerSelection, count)
			lease.common = make([]*hunterSnapshot, count)
			i := 0
			for e := r.edges; e != nil; e = e.next {
				box := e.owner.common
				s.snapshotRef(box)
				lease.common[i] = box
				lease.owners[i] = HTTPOwnerSelection{Common: box.value, Metadata: e.owner.metadata}
				i++
			}
		}
		snapshot := r.snapshot.value
		available := min(s.cfg.MaxContentBytes-session.content, int(min(uint64(math.MaxInt), s.cfg.MaxBytes-s.stats.RetainedBytes)))
		s.mu.Unlock()
		var err error
		if independent {
			provider, ok := snapshot.(HTTPIndependentSnapshot)
			if !ok {
				err = fmt.Errorf("HTTP independent selection unavailable")
			} else {
				n := provider.IndependentSnapshotSize()
				if n < 0 || n > available {
					err = fmt.Errorf("invalid HTTP independent snapshot budget")
				} else {
					s.mu.Lock()
					if !s.reserve(session, uint64(n), n) {
						err = fmt.Errorf("HTTP independent snapshot reservation refused")
					} else {
						lease.bytes += n
						lease.content += n
					}
					s.mu.Unlock()
					if err == nil {
						snapshot, err = provider.IndependentSnapshot(n)
						if err == nil && (snapshot == nil || snapshot.Bytes() < 0 || snapshot.Bytes() > n) {
							err = fmt.Errorf("HTTP independent snapshot exceeded reservation")
						}
						available -= n
					}
				}
			}
		}
		budget := 0
		if err == nil {
			budget, err = s.provider.(HTTPGroupedSelectionBudgetProvider).HTTPOriginalOwnersBudget(snapshot, count)
			if err == nil && (budget < 0 || budget > available) {
				err = fmt.Errorf("invalid HTTP original proof budget")
			}
		}
		if err == nil {
			s.mu.Lock()
			if session.failed || s.closed || !s.reserve(session, uint64(budget), budget) {
				err = fmt.Errorf("HTTP original proof reservation refused")
			} else {
				lease.bytes += budget
				lease.content += budget
			}
			s.mu.Unlock()
		}
		var selected HTTPSelectedContribution
		if err == nil {
			selected, err = s.provider.(HTTPGroupedSelectionProvider).SelectHTTPOriginalOwners(snapshot, lease.owners, budget)
			if err == nil && (selected.Bytes < 0 || selected.Bytes > budget) {
				err = fmt.Errorf("HTTP original proof exceeded reservation")
			}
		}
		s.mu.Lock()
		if err == nil && (session.failed || s.closed) {
			err = fmt.Errorf("HTTP original proof owner terminated")
		}
		if err == nil {
			s.release(session, uint64(budget-selected.Bytes), budget-selected.Bytes)
			lease.bytes -= budget - selected.Bytes
			lease.content -= budget - selected.Bytes
			lease.selected = selected
			r.independentSelected = independent && (selected.Forward != nil || selected.ForwardRetained != nil)
		}
		if err != nil {
			s.abort(session)
		}
		s.mu.Unlock()
		if err != nil {
			lease.Release()
			return nil, err
		}
		if selected.Forward == nil && selected.ForwardRetained == nil {
			if independent && r.payload > 0 {
				s.mu.Lock()
				// A completed HTTP proof may wait behind an older connection's
				// publication frontier until after this worker finalizes. A failed
				// packet-local probe must leave that ready semantic candidate for
				// AcquireReady, without reviving unfinished finalized evidence.
				if !session.failed && (!session.finalized || s.originalReady(r)) && !s.closed {
					for _, box := range lease.common {
						s.snapshotRelease(session, box)
					}
					s.release(session, uint64(lease.bytes), lease.content)
					r.leased = false
					r.independent = false
					at := &session.head
					for *at != nil && (*at).id < r.id {
						at = &(*at).next
					}
					r.next = *at
					*at = r
					if r.next == nil {
						session.tail = r
					}
					session.leases--
					s.stats.LeasedPackets--
					lease.original = nil
					lease.owners = nil
					lease.common = nil
					s.mu.Unlock()
					return nil, nil
				}
				s.mu.Unlock()
			}
			lease.Release()
			continue
		}
		s.mu.Lock()
		if s.ordered {
			r.pendingLease = lease
		}
		s.mu.Unlock()
		return lease, nil
	}
}

func (s *HunterBufferStore) removeQueued(session *HunterBufferSession, r *hunterOriginal) {
	at := &session.head
	for *at != nil && *at != r {
		at = &(*at).next
	}
	if *at == nil {
		return
	}
	*at = r.next
	r.next = nil
	session.tail = nil
	for next := session.head; next != nil; next = next.next {
		session.tail = next
	}
}
func (s *HunterBufferStore) DropOriginal(session *HunterBufferSession, id HTTPOriginalID) bool {
	removed, _ := s.dropOriginal(session, id)
	return removed
}
func (s *HunterBufferStore) dropOriginal(session *HunterBufferSession, id HTTPOriginalID) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || session.jobs > 0 {
		return false, false
	}
	r := s.original(session, id)
	if r == nil || r.leased {
		return false, false
	}
	lost := r.packetCharged && !r.independentSelected
	s.removeQueued(session, r)
	s.stats.DroppedPackets++
	s.drop(session, r)
	s.retireReleased(session)
	s.retire(session)
	return true, lost
}
func (s *HunterBufferStore) StopDirection(session *HunterBufferSession, direction int, begin int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || direction < 0 || direction > 1 || begin < 0 {
		return
	}
	if !session.stopped[direction] || begin < session.stopAt[direction] {
		session.stopped[direction] = true
		session.stopAt[direction] = begin
	}
	if session.jobs > 0 {
		return
	}
	for r := session.live; r != nil; {
		next := r.liveNext
		if r.sent && r.mapped && r.rangeValue.Direction == direction && r.rangeValue.End > session.stopAt[direction] {
			s.drop(session, r)
		}
		r = next
	}

	s.retire(session)
}

// CompareRetainedOverlap compares only the exact original payload bytes still
// charged by this session, including asynchronous producer leases. A conflict
// fences selection under the same mutex before the caller sees its count.
func (s *HunterBufferStore) CompareRetainedOverlap(session *HunterBufferSession, direction int, begin int64, incoming []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || session.failed || direction < 0 || direction > 1 || begin < 0 || int64(len(incoming)) > math.MaxInt64-begin {
		return 0
	}
	differences := 0
	for i, value := range incoming {
		offset := begin + int64(i)
		for r := session.live; r != nil; r = r.liveNext {
			if !r.mapped || r.rangeValue.Direction != direction || offset < r.rangeValue.Begin || offset >= r.rangeValue.End || len(r.payloadData) != r.payload {
				continue
			}
			if r.payloadData[offset-r.rangeValue.Begin] != value {
				differences++
				break
			}
		}
	}

	if differences > 0 {
		s.abort(session)
		s.retire(session)
	}
	return differences
}

func (s *HunterBufferStore) afterMutation(session *HunterBufferSession) {
	if !s.valid(session) || session.jobs > 0 {
		return
	}
	if session.failed {
		s.abort(session)
	} else {

		for r := session.live; r != nil; {
			next := r.liveNext
			if r.sent && r.mapped && (r.covered == r.rangeValue.End && r.edges != nil || session.stopped[r.rangeValue.Direction] && r.rangeValue.End > session.stopAt[r.rangeValue.Direction]) {
				s.drop(session, r)
			}
			r = next
		}
		if session.ended && session.workers == 0 {
			s.finish(session)
		}
	}
	s.retireReleased(session)
	s.retire(session)
}
func (s *HunterBufferStore) retainContribution(session *HunterBufferSession, r *hunterOriginal) {
	const descriptor = int(unsafe.Sizeof(hunterOriginal{}))
	s.release(session, r.bytes-uint64(descriptor), 0)
	if r.packetCharged {
		s.stats.RetainedPackets--
		s.stats.RetainedRawBytes -= uint64(r.raw)
	}
	r.packetCharged = false
	r.sent = true
	r.leased = false
	r.info = capture.PacketInfo{}
	r.payloadData = nil
	r.raw = 0
	r.bytes = uint64(descriptor)
	if session.jobs == 0 && r.mapped && r.covered == r.rangeValue.End && r.edges != nil {
		s.drop(session, r)
	}
}

// RetireReleasedThrough records native release without discarding history still
// needed by queued/coalesced originals or producer leases. Unmapped contributions
// prevent advancement until their exact native coordinates are supplied.
func (s *HunterBufferStore) RetireReleasedThrough(session *HunterBufferSession, direction int, end int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid(session) || direction < 0 || direction > 1 || end < 0 {
		return fmt.Errorf("invalid HTTP history release")
	}
	session.releaseRequested[direction] = max(session.releaseRequested[direction], end)
	s.retireReleased(session)
	s.retire(session)
	return nil
}
func (s *HunterBufferStore) retireReleased(session *HunterBufferSession) {
	if !s.valid(session) || session.jobs > 0 {
		return
	}
	for direction := 0; direction < 2; direction++ {
		safe := session.releaseRequested[direction]
		for r := session.live; r != nil; r = r.liveNext {
			if !r.mapped {
				safe = session.retired[direction]
				break
			}
			if r.rangeValue.Direction == direction {
				safe = min(safe, r.rangeValue.Begin)
			}
		}
		if safe <= session.retired[direction] {
			continue
		}
		spans := &session.spans[direction]
		for *spans != nil {
			span := *spans
			if span.value.End <= safe {
				*spans = span.next
				s.release(session, uint64(unsafe.Sizeof(hunterSpan{})), int(unsafe.Sizeof(hunterSpan{})))
			} else {
				spans = &span.next
			}
		}
		session.retired[direction] = safe
	}
	for o := session.owners; o != nil; o = o.next {
		held := false
		for direction := range session.spans {
			for span := session.spans[direction]; span != nil; span = span.next {
				if span.owner == o {
					held = true
					break
				}
			}
		}
		if !held {
			o.closed = true
		}
	}
	s.collectOwners(session)
}
