package email

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unsafe"
)

// Transaction identities are client stream offsets inside this exact native
// SMTP session. Zero is a valid transaction start, not unavailable ownership.
// The native observer checks offset exhaustion before consuming input.
type smtpOwnershipKind uint8

const (
	smtpOwnershipUnavailable smtpOwnershipKind = iota
	smtpOwnershipTransaction
	smtpOwnershipControl
	smtpOwnershipEncrypted
)

type smtpOwnedRange struct {
	begin, end  int64
	transaction int64
	kind        smtpOwnershipKind
	reply       bool // native final/abandoned reply reference, not completion evidence
}

// The owner supplies a metadata reservation before enabling the ledger. None of
// its methods may call back into SMTP or abort a generation while smtp.mu is held.
type smtpOwnershipQuota interface {
	Grow(int) bool
	Shrink(int) bool
	Release()
}

type smtpOwnershipLedger struct {
	ranges          [2][]smtpOwnedRange // semantic client/server directions
	retired         [2]int64
	quota           smtpOwnershipQuota
	bytes           int // descriptor plus allocated range capacities
	snapshots       int
	closing         bool
	completed       int64
	completionKnown bool
}

const smtpOwnershipLedgerBytes = int(unsafe.Sizeof(smtpOwnershipLedger{}))
const smtpOwnedRangeBytes = int(unsafe.Sizeof(smtpOwnedRange{}))
const smtpOwnershipSnapshotBytes = int(unsafe.Sizeof(smtpOwnershipSnapshot{}))

func (s *smtpSession) enableOwnership(quota smtpOwnershipQuota) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if quota == nil || s.ownership != nil || s.ownershipClosed || s.ended || !s.reserveControl(smtpOwnershipLedgerBytes) || !quota.Grow(smtpOwnershipLedgerBytes) {
		return false
	}
	s.ownership = &smtpOwnershipLedger{quota: quota, bytes: smtpOwnershipLedgerBytes}
	return true
}

func (s *smtpSession) appendOwnershipLocked(dir int, begin, end int64, kind smtpOwnershipKind, transaction int64, reply ...bool) bool {
	finalReply := len(reply) != 0 && reply[0]
	l := s.ownership
	if l == nil {
		return true // ordinary non-hunter consumers do not retain this ledger
	}
	if l.closing || begin < l.retired[dir] || end <= begin {
		return false
	}
	ranges := l.ranges[dir]
	if len(ranges) > 0 {
		last := &ranges[len(ranges)-1]
		if last.end != begin {
			return false
		}
		if last.kind == kind && last.transaction == transaction && last.reply == finalReply {
			last.end = end
			return true
		}
	}
	if len(ranges) == cap(ranges) {
		if cap(ranges) > math.MaxInt/2 || len(ranges) == math.MaxInt {
			return false
		}
		capacity := max(1, cap(ranges)*2)
		for {
			if capacity > math.MaxInt/smtpOwnedRangeBytes {
				return false
			}
			extra := (capacity - cap(ranges)) * smtpOwnedRangeBytes
			if s.reserveControl(extra) && l.quota.Grow(extra) {
				next := make([]smtpOwnedRange, len(ranges), capacity)
				copy(next, ranges)
				ranges = next
				l.bytes += extra
				break
			}
			if capacity == len(ranges)+1 {
				return false
			}
			capacity = len(ranges) + 1
		}
	}
	l.ranges[dir] = append(ranges, smtpOwnedRange{begin: begin, end: end, kind: kind, transaction: transaction, reply: finalReply})
	return true
}

func (s *smtpSession) serverOwnershipLocked(line string) (smtpOwnershipKind, int64) {
	if len(line) < 3 {
		return smtpOwnershipUnavailable, 0
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil || code < 100 || code > 599 || len(line) > 3 && line[3] != ' ' && line[3] != '-' || s.replyCode != 0 && code != s.replyCode {
		return smtpOwnershipUnavailable, 0
	}
	if len(s.commands) == 0 || s.commands[0].end != s.replyCommandEnd {
		return smtpOwnershipControl, 0
	}
	command := s.commands[0]
	switch command.name {
	case "MAIL", "RCPT", "DATA", "DATA_END":
		return smtpOwnershipTransaction, command.transactionBegin
	default:
		return smtpOwnershipControl, 0
	}
}

// snapshotOwnership copies only the requested completion ranges. Its quota stays
// held until Release, even if native teardown closes the source ledger meanwhile.
// Store predicates can query this immutable view without acquiring SMTP locks.
func (s *smtpSession) snapshotOwnership(begins, ends [2]int64) *smtpOwnershipSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotOwnershipLocked(begins, ends)
}

func (s *smtpSession) snapshotAvailableOwnership() *smtpOwnershipSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownership == nil {
		return nil
	}
	return s.snapshotOwnershipLocked(s.ownership.retired, s.next)
}

func (s *smtpSession) snapshotOwnershipLocked(begins, ends [2]int64) *smtpOwnershipSnapshot {
	l := s.ownership
	if l == nil || l.closing {
		return nil
	}
	counts, bytes := [2]int{}, smtpOwnershipSnapshotBytes
	for dir := range 2 {
		if begins[dir] < l.retired[dir] || ends[dir] < begins[dir] {
			return nil
		}
		for _, r := range l.ranges[dir] {
			if r.end > begins[dir] && r.begin < ends[dir] {
				if bytes > math.MaxInt-smtpOwnedRangeBytes {
					return nil
				}
				bytes += smtpOwnedRangeBytes
				counts[dir]++
			}
		}
	}
	if !s.reserveControl(bytes) || !l.quota.Grow(bytes) {
		return nil
	}
	s.ownershipSnapshots += bytes
	l.snapshots++
	view := &smtpOwnershipSnapshot{session: s, ledger: l, bytes: bytes, begins: begins, ends: ends, retired: l.retired, completed: l.completed, completionKnown: l.completionKnown}
	oldest := s.transactionBegin
	for _, command := range s.commands {
		switch command.name {
		case "MAIL", "RCPT", "DATA", "DATA_END":
			oldest = min(oldest, command.transactionBegin)
		}
	}
	if s.inData && s.activeData != nil {
		oldest = min(oldest, s.activeData.clientBegin)
	}
	if oldest > 0 {
		view.closedThrough, view.closureKnown = oldest-1, true
	}
	for dir := range 2 {
		view.ranges[dir] = make([]smtpOwnedRange, 0, counts[dir])
		for _, r := range l.ranges[dir] {
			if r.end > begins[dir] && r.begin < ends[dir] {
				r.begin, r.end = max(r.begin, begins[dir]), min(r.end, ends[dir])
				view.ranges[dir] = append(view.ranges[dir], r)
			}
		}
	}
	return view
}

type smtpOwnershipSnapshot struct {
	session         *smtpSession
	ledger          *smtpOwnershipLedger
	ranges          [2][]smtpOwnedRange
	begins, ends    [2]int64
	retired         [2]int64
	completed       int64
	completionKnown bool
	closedThrough   int64
	closureKnown    bool
	bytes           int
	once            sync.Once
}

func (v *smtpOwnershipSnapshot) owns(dir int, begin, end, transaction int64) bool {
	if v == nil || dir < 0 || dir > 1 || begin < v.begins[dir] || end > v.ends[dir] || end <= begin {
		return false
	}
	ranges := v.ranges[dir]
	index := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > begin })
	for index < len(ranges) && begin < end {
		r := ranges[index]
		if r.begin > begin || r.kind != smtpOwnershipTransaction || r.transaction != transaction {
			return false
		}
		begin = r.end
		index++
	}
	return begin >= end
}

func (v *smtpOwnershipSnapshot) touchesOwner(dir int, begin, end, transaction int64) bool {
	if v == nil || dir < 0 || dir > 1 || end <= begin {
		return false
	}
	ranges := v.ranges[dir]
	index := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > begin })
	for ; index < len(ranges) && ranges[index].begin < end; index++ {
		r := ranges[index]
		if r.kind == smtpOwnershipTransaction && r.transaction == transaction {
			return true
		}
	}
	return false
}

// independent reports complete framing that no longer depends on a pending
// message. It grants no selection itself; the original still needs captured IP
// or explicit empty-policy evidence and must satisfy the local selector guard.
func (v *smtpOwnershipSnapshot) independent(dir int, begin, end int64) bool {
	if v == nil || dir < 0 || dir > 1 || end <= begin {
		return false
	}
	if end <= v.retired[dir] {
		return true // bounded history retired: only independent packet proof applies
	}
	if begin < v.begins[dir] || end > v.ends[dir] {
		return false
	}
	ranges := v.ranges[dir]
	index := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > begin })
	for ; index < len(ranges) && begin < end; index++ {
		r := ranges[index]
		if r.begin > begin || r.kind == smtpOwnershipTransaction && (!v.completionKnown || r.transaction > v.completed) {
			return false
		}
		begin = r.end
	}
	return begin >= end
}

func (s *smtpSession) completeOwnership(transaction int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.ownership; l != nil && !l.closing && (!l.completionKnown || transaction > l.completed) {
		l.completed, l.completionKnown = transaction, true
	}
}

func (v *smtpOwnershipSnapshot) Release() {
	if v == nil {
		return
	}
	v.once.Do(func() {
		s := v.session
		s.mu.Lock()
		defer s.mu.Unlock()
		l := v.ledger
		for dir := range 2 {
			clear(v.ranges[dir])
			v.ranges[dir] = nil
		}
		s.ownershipSnapshots -= v.bytes
		l.snapshots--
		if !l.quota.Shrink(v.bytes) {
			panic("SMTP ownership snapshot reservation mismatch")
		}
		if l.closing && l.snapshots == 0 {
			l.quota.Release()
		}
	})
}

func (s *smtpSession) retireOwnership(through [2]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.ownership
	if l == nil || l.closing {
		return
	}
	for dir := range 2 {
		if through[dir] <= l.retired[dir] {
			continue
		}
		l.retired[dir] = through[dir]
		ranges := l.ranges[dir]
		first := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > through[dir] })
		copy(ranges, ranges[first:])
		clear(ranges[len(ranges)-first:])
		ranges = ranges[:len(ranges)-first]
		if len(ranges) > 0 {
			ranges[0].begin = max(ranges[0].begin, through[dir])
		} else if cap(ranges) > 0 {
			bytes := cap(ranges) * smtpOwnedRangeBytes
			l.bytes -= bytes
			if !l.quota.Shrink(bytes) {
				panic("SMTP ownership range reservation mismatch")
			}
			ranges = nil
		}
		l.ranges[dir] = ranges
	}
}

func (s *smtpSession) releaseOwnership() {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.ownership
	if l == nil {
		return
	}
	l.closing = true
	s.ownershipClosed = true
	for _, decision := range s.data {
		s.releaseCompletionMark(decision)
	}
	for dir := range 2 {
		clear(l.ranges[dir])
		l.ranges[dir] = nil
	}
	if l.snapshots == 0 {
		l.quota.Release()
	} else if !l.quota.Shrink(l.bytes) {
		panic("SMTP ownership ledger reservation mismatch")
	}
	s.ownership = nil
}

// Partial lines remain unclassified until their complete control framing is
// captured. Unknown lines and AUTH continuations never acquire a nearby owner.
func smtpOwnershipLine(raw []byte) string {
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
}
