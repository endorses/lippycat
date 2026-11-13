//go:build hunter || tap || all

package email

import (
	"fmt"
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// mailOwnershipGraph retains references to store-owned originals, never another
// raw copy. All methods, including lease release, require the owner's lock. Its
// quota must exclusively belong to this graph and be a non-reentrant adapter for
// that lock: in particular the public MailMetadataReservation methods cannot be
// called with MailBufferStore.mu held. Construction failure leaves the quota to
// its caller; successful construction transfers its release to close.
// No method invokes policy, forwarding, cancellation, or loss callbacks.
//
// The graph accounts its descriptors, common evidence, completed metadata and
// lease descriptors. The store remains responsible for charging each borrowed
// original and capture-time snapshot until its record/lease is released.
type mailOwnershipGraph struct {
	quota            smtpOwnershipQuota
	limit, bytes     int
	nextID           uint64
	head, tail       *mailGraphOriginal
	live             *mailGraphOriginal
	owners           *mailGraphOwner
	leases           int
	closed, released bool
	closedThrough    int64
	closureKnown     bool
}

type mailOriginalRef struct {
	graph  *mailOwnershipGraph
	record *mailGraphOriginal
	id     uint64
}
type mailGraphOriginal struct {
	graph               *mailOwnershipGraph
	id                  uint64
	info                capture.PacketInfo
	snapshot            MailSelectionSnapshot
	direction           int
	begin, end, covered int64
	ranges, lastRange   *mailGraphRange
	edges, lastEdge     *mailGraphEdge
	next                *mailGraphOriginal
	liveNext            *mailGraphOriginal
	leased, released    bool
}
type mailGraphRange struct {
	value smtpOwnedRange
	next  *mailGraphRange
}
type mailGraphEdge struct {
	owner       *mailGraphOwner
	contributed bool
	next        *mailGraphEdge
}
type mailOwnerVerdict uint8

const (
	mailOwnerUnavailable mailOwnerVerdict = iota
	mailOwnerRejected
	mailOwnerAccepted
)

type mailGraphOwner struct {
	id                     int64
	common                 MailSelectionSnapshot
	commonBytes            int
	metadata               *types.EmailMetadata
	metadataBytes          int
	refs                   int
	resolved, nativeClosed bool
	verdict                mailOwnerVerdict
	next                   *mailGraphOwner
}

// A lease preserves the original and every owner summary through downstream
// publication. Owners are immutable borrowed inputs and must not be mutated.
// transactionOnly is false for any control, unavailable or encrypted byte; such
// an original cannot gain message-derived authority for those bytes. Its caller
// may use independent packet evidence, subject to the returned local verdict.
type mailGraphLease struct {
	graph           *mailOwnershipGraph
	original        mailOriginalRef
	owners          []MailOwnerSelection
	verdict         mailOwnerVerdict
	transactionOnly bool
	bytes           int
	released        bool
}

const (
	mailGraphBytes         = int(unsafe.Sizeof(mailOwnershipGraph{}))
	mailGraphOriginalBytes = int(unsafe.Sizeof(mailGraphOriginal{}))
	mailGraphRangeBytes    = int(unsafe.Sizeof(mailGraphRange{}))
	mailGraphEdgeBytes     = int(unsafe.Sizeof(mailGraphEdge{}))
	mailGraphOwnerBytes    = int(unsafe.Sizeof(mailGraphOwner{}))
	mailGraphLeaseBytes    = int(unsafe.Sizeof(mailGraphLease{}))
	mailGraphSummaryBytes  = int(unsafe.Sizeof(MailOwnerSelection{}))
)

func newMailOwnershipGraph(quota smtpOwnershipQuota, limit int) (*mailOwnershipGraph, error) {
	if quota == nil || limit < 0 || !quota.Grow(mailGraphBytes) {
		return nil, fmt.Errorf("mail original graph reservation refused")
	}
	return &mailOwnershipGraph{quota: quota, limit: limit, bytes: mailGraphBytes}, nil
}
func (g *mailOwnershipGraph) charge(n int) bool {
	if n < 0 || g.released || n > math.MaxInt-g.bytes || !g.quota.Grow(n) {
		return false
	}
	g.bytes += n
	return true
}
func (g *mailOwnershipGraph) uncharge(n int) {
	if n < 0 || n > g.bytes || !g.quota.Shrink(n) {
		panic("mail original graph accounting mismatch")
	}
	g.bytes -= n
}
func (g *mailOwnershipGraph) original(ref mailOriginalRef) (*mailGraphOriginal, error) {
	r := ref.record
	if ref.graph != g || r == nil || r.graph != g || ref.id != r.id || r.released {
		return nil, fmt.Errorf("foreign or retired mail original")
	}
	return r, nil
}

// registerOriginal borrows the already retained packet and snapshot. begin/end
// are checked semantic stream offsets (client direction 0, server direction 1),
// not TCP sequence numbers. Zero payload originals have an immediately complete empty span.
func (g *mailOwnershipGraph) registerOriginal(info capture.PacketInfo, snapshot MailSelectionSnapshot, direction int, begin, end int64) (mailOriginalRef, error) {
	if g == nil || g.closed || direction < 0 || direction > 1 || begin < 0 || end < begin || info.Packet == nil || snapshot == nil || snapshot.Bytes() < 0 || g.nextID == math.MaxUint64 {
		return mailOriginalRef{}, fmt.Errorf("invalid mail original registration")
	}
	if !g.charge(mailGraphOriginalBytes) {
		return mailOriginalRef{}, fmt.Errorf("mail original descriptor reservation refused")
	}
	g.nextID++
	r := &mailGraphOriginal{graph: g, id: g.nextID, info: info, snapshot: snapshot, direction: direction, begin: begin, end: end, covered: begin}
	if g.tail == nil {
		g.head = r
	} else {
		g.tail.next = r
	}
	g.tail = r
	r.liveNext = g.live
	g.live = r
	return mailOriginalRef{graph: g, record: r, id: r.id}, nil
}
func (g *mailOwnershipGraph) owner(id int64) *mailGraphOwner {
	for o := g.owners; o != nil; o = o.next {
		if o.id == id {
			return o
		}
	}
	return nil
}

// assignRange appends contiguous, disjoint coverage. Each first edge contributes
// this original's snapshot before that owner can resolve. Repeated ranges for an
// already discovered owner do not intersect the same contribution again. An
// additional original after resolution/closure is refused, even a retransmit:
// retained history is never guessed to authorize unseen bytes.
func (g *mailOwnershipGraph) assignRange(ref mailOriginalRef, value smtpOwnedRange) error {
	return g.assignOriginalRange(ref, value, true)
}

// assignReplyRange binds a native-proven final or abandoned-envelope reply to an existing,
// still native-open owner, before or after parser completion. The caller must obtain that association from the
// native command queue; matching offsets or a guessed latest owner is not proof.
// A reply keeps its own capture-time snapshot for grouped selection and local
// lifetime guards. It neither intersects nor replaces the completed-message
// common evidence: later policy cannot revive or widen that earlier proof.
func (g *mailOwnershipGraph) assignReplyRange(ref mailOriginalRef, value smtpOwnedRange) error {
	return g.assignOriginalRange(ref, value, false)
}

func (g *mailOwnershipGraph) assignOriginalRange(ref mailOriginalRef, value smtpOwnedRange, contributes bool) error {
	return g.assignClassifiedRange(ref, value, contributes, nil, false)
}
func (g *mailOwnershipGraph) assignClassifiedRange(ref mailOriginalRef, value smtpOwnedRange, contributes bool, sourceOwner *mailGraphOwner, replay bool) error {
	r, err := g.original(ref)
	if err != nil {
		return err
	}
	if g.closed || r.leased || value.begin != r.covered || value.end <= value.begin || value.end > r.end || value.kind > smtpOwnershipEncrypted || value.kind == smtpOwnershipTransaction && value.transaction < 0 {
		return fmt.Errorf("invalid or overlapping mail original classification")
	}
	var o *mailGraphOwner
	newEdge, newOwner := false, false
	var edge *mailGraphEdge
	updateCommon := false
	if !contributes && !replay && (value.kind != smtpOwnershipTransaction || r.direction != 1) {
		return fmt.Errorf("native mail reply requires server transaction ownership")
	}
	if value.kind == smtpOwnershipTransaction {
		o = g.owner(value.transaction)
		if replay {
			o = sourceOwner
			if o == nil || o.id != value.transaction {
				return fmt.Errorf("retained mail owner missing")
			}
		}
		if !contributes && !replay && (o == nil || o.nativeClosed || g.closureKnown && value.transaction <= g.closedThrough) {
			return fmt.Errorf("native mail reply owner unavailable")
		}
		found := false
		for e := r.edges; e != nil; e = e.next {
			if e.owner == o && o != nil {
				found = true
				edge = e
				break
			}
		}
		if !found {
			if contributes && (o != nil && (o.resolved || o.nativeClosed) || g.closureKnown && value.transaction <= g.closedThrough) {
				return fmt.Errorf("late contribution to completed mail owner")
			}
			newEdge = true
			newOwner = o == nil
			if o != nil && o.refs == math.MaxInt {
				return fmt.Errorf("mail owner reference exhaustion")
			}
		}
		updateCommon = contributes && (newEdge || edge != nil && !edge.contributed)
		if updateCommon && (o != nil && (o.resolved || o.nativeClosed) || g.closureKnown && value.transaction <= g.closedThrough) {
			return fmt.Errorf("late novel contribution to completed mail owner")
		}
	}
	descriptors := mailGraphRangeBytes
	if newEdge {
		descriptors += mailGraphEdgeBytes
	}
	if newOwner {
		descriptors += mailGraphOwnerBytes
	}
	if !g.charge(descriptors) {
		return fmt.Errorf("mail original classification reservation refused")
	}
	var common MailSelectionSnapshot
	commonBytes := 0
	if updateCommon {
		previous := r.snapshot
		if o != nil {
			previous = o.common
		}
		// Intersect's representation cannot exceed its smaller input. Reserve
		// that checked bound before it allocates, rather than reserving the
		// entire configured metadata envelope while existing state is live.
		// Old common evidence stays charged until replacement succeeds.
		bound := min(g.limit, previous.Bytes(), r.snapshot.Bytes())
		if !g.charge(bound) {
			g.uncharge(descriptors)
			return fmt.Errorf("mail owner common evidence reservation refused")
		}
		common, err = previous.Intersect(r.snapshot, bound)
		if err != nil || common == nil || common.Bytes() < 0 || common.Bytes() > bound {
			g.uncharge(bound + descriptors)
			return fmt.Errorf("invalid mail owner common evidence: %v", err)
		}
		commonBytes = common.Bytes()
		g.uncharge(bound - commonBytes)
		if newOwner {
			o = &mailGraphOwner{id: value.transaction, next: g.owners}
			g.owners = o
		} else {
			g.uncharge(o.commonBytes)
		}
		o.common = common
		o.commonBytes = commonBytes
	}
	if newEdge {
		o.refs++
		e := &mailGraphEdge{owner: o, contributed: contributes}
		if r.lastEdge == nil {
			r.edges = e
		} else {
			r.lastEdge.next = e
		}
		r.lastEdge = e
	}
	if updateCommon && edge != nil {
		edge.contributed = true
	}
	n := &mailGraphRange{value: value}
	if r.lastRange == nil {
		r.ranges = n
	} else {
		r.lastRange.next = n
	}
	r.lastRange = n
	r.covered = value.end
	return nil
}

// resolveOwner freezes completion facts and a mandatory local verdict. The
// caller must first discover all contributing originals. Owner common evidence
// was accumulated by the graph; passing a more permissive replacement is not an
// option. Accepted verdicts require typed completed metadata.
func (g *mailOwnershipGraph) resolveOwner(id int64, metadata *types.EmailMetadata, verdict mailOwnerVerdict) error {
	o := g.owner(id)
	if g.closed || o == nil || o.resolved || verdict > mailOwnerAccepted || verdict == mailOwnerAccepted && metadata == nil {
		return fmt.Errorf("invalid mail owner completion")
	}
	n, ok := mailGraphMetadataBytes(metadata, g.limit)
	if !ok {
		return fmt.Errorf("mail owner metadata exceeds bound")
	}
	if !g.charge(n) {
		return fmt.Errorf("mail owner metadata reservation refused")
	}
	o.metadata = cloneMailGraphMetadata(metadata)
	o.metadataBytes = n
	o.verdict = verdict
	o.resolved = true
	g.retireOwners()
	return nil
}

// closeOwnersThrough is a monotonic native closure fence, separate from parser
// completion: replies such as DATA_END may still be classified after completion
// using an existing original edge. New contributions at/below this fence refuse.
// Advancing the fence requires native evidence that earlier owner starts cannot
// receive new contributions; calling it out of native order is conservative.
func (g *mailOwnershipGraph) closeOwnersThrough(id int64) error {
	if g.closed || id < 0 || g.closureKnown && id < g.closedThrough {
		return fmt.Errorf("invalid mail owner closure fence")
	}
	g.closedThrough = id
	g.closureKnown = true
	for o := g.owners; o != nil; o = o.next {
		if o.id <= id {
			o.nativeClosed = true
		}
	}
	g.retireOwners()
	return nil
}
func (g *mailOwnershipGraph) retireOwners() {
	link := &g.owners
	for *link != nil {
		o := *link
		if o.refs != 0 || !o.nativeClosed || !o.resolved && !g.closed {
			link = &o.next
			continue
		}
		*link = o.next
		g.uncharge(mailGraphOwnerBytes + o.commonBytes + o.metadataBytes)
		o.common = nil
		o.metadata = nil
		o.next = nil
	}
}

// acquireReady detaches exactly the queue head, preserving capture order. Every
// payload byte must have a classification and every discovered owner must have
// a terminal verdict. independentAllowed is a previously captured local verdict
// for bytes without transaction fields, never a policy callback under the lock.
// Even rejected originals produce a releasable lease so they cannot block later
// records. The optional independent branch is allowed only after the caller has
// selected captured whole-packet authority with no local positive selector. It
// borrows no mutable pending-owner common evidence, while keeping edge pins.
func (g *mailOwnershipGraph) acquireReady(independentAllowed bool, independentBranch ...bool) (*mailGraphLease, error) {
	force := len(independentBranch) > 0 && independentBranch[0]
	if force && !independentAllowed {
		return nil, fmt.Errorf("independent mail branch lacks local permission")
	}
	if g.closed || g.head == nil {
		return nil, nil
	}
	r := g.head
	if r.covered != r.end {
		return nil, nil
	}
	count := 0
	verdict := mailOwnerAccepted
	for e := r.edges; e != nil; e = e.next {
		if force {
			continue
		}
		if !e.owner.resolved {
			return nil, nil
		}
		if e.owner.verdict == mailOwnerUnavailable {
			verdict = mailOwnerUnavailable
		} else if e.owner.verdict == mailOwnerRejected && verdict != mailOwnerUnavailable {
			verdict = mailOwnerRejected
		}
		count++
	}
	onlyTransactions := r.begin != r.end
	if force {
		onlyTransactions = false
	}
	for n := r.ranges; n != nil; n = n.next {
		if n.value.kind != smtpOwnershipTransaction {
			onlyTransactions = false
		}
	}
	if !onlyTransactions && !independentAllowed {
		verdict = mailOwnerRejected
	}
	if count > (math.MaxInt-mailGraphLeaseBytes)/mailGraphSummaryBytes || g.leases == math.MaxInt {
		return nil, fmt.Errorf("mail original lease exhaustion")
	}
	n := mailGraphLeaseBytes + count*mailGraphSummaryBytes
	if !g.charge(n) {
		return nil, fmt.Errorf("mail original lease reservation refused")
	}
	summaries := make([]MailOwnerSelection, count)
	i := 0
	for e := r.edges; e != nil; e = e.next {
		if force {
			continue
		}
		summaries[i] = MailOwnerSelection{Common: e.owner.common, Metadata: e.owner.metadata}
		i++
	}
	lease := &mailGraphLease{graph: g, original: mailOriginalRef{g, r, r.id}, owners: summaries, verdict: verdict, transactionOnly: onlyTransactions, bytes: n}
	g.head = r.next
	if g.head == nil {
		g.tail = nil
	}
	r.next = nil
	r.leased = true
	g.leases++
	return lease, nil
}
func (l *mailGraphLease) packet() (capture.PacketInfo, MailSelectionSnapshot, bool) {
	if l == nil || l.released {
		return capture.PacketInfo{}, nil, false
	}
	r := l.original.record
	return r.info, r.snapshot, true
}
func (g *mailOwnershipGraph) releaseOriginal(r *mailGraphOriginal) {
	link := &g.live
	for *link != nil && *link != r {
		link = &(*link).liveNext
	}
	if *link != r {
		panic("mail original absent from live graph")
	}
	*link = r.liveNext
	r.liveNext = nil
	n := mailGraphOriginalBytes
	for x := r.ranges; x != nil; x = x.next {
		n += mailGraphRangeBytes
	}
	for e := r.edges; e != nil; e = e.next {
		e.owner.refs--
		n += mailGraphEdgeBytes
	}
	r.info = capture.PacketInfo{}
	r.snapshot = nil
	r.ranges = nil
	r.lastRange = nil
	r.edges = nil
	r.lastEdge = nil
	r.released = true
	r.next = nil
	g.uncharge(n)
	g.retireOwners()
}
func (l *mailGraphLease) release() {
	if l == nil || l.released {
		return
	}
	g := l.graph
	l.released = true
	g.releaseOriginal(l.original.record)
	l.owners = nil
	g.uncharge(l.bytes)
	g.leases--
	g.finishClose()
}
func (g *mailOwnershipGraph) close() {
	if g == nil || g.closed {
		return
	}
	g.closed = true
	for o := g.owners; o != nil; o = o.next {
		o.nativeClosed = true
	}
	for g.head != nil {
		r := g.head
		g.head = r.next
		g.releaseOriginal(r)
	}
	g.tail = nil
	g.retireOwners()
	g.finishClose()
}
func (g *mailOwnershipGraph) finishClose() {
	if !g.closed || g.leases != 0 || g.released {
		return
	}
	if g.owners != nil || g.bytes != mailGraphBytes {
		panic("mail original graph terminal accounting mismatch")
	}
	g.quota.Release()
	g.bytes = 0
	g.released = true
}

func mailGraphMetadataBytes(m *types.EmailMetadata, limit int) (int, bool) {
	if m == nil {
		return 0, true
	}
	payload, ok := emailMetadataBytes(m, limit)
	if !ok {
		return 0, false
	}
	base := int(unsafe.Sizeof(types.EmailMetadata{}))
	if payload > limit-base {
		return 0, false
	}
	total := base + payload
	for _, list := range [][]string{m.RcptTo, m.IMAPFlags} {
		if len(list) > (limit-total)/int(unsafe.Sizeof("")) {
			return 0, false
		}
		total += len(list) * int(unsafe.Sizeof(""))
	}
	return total, true
}
func cloneMailGraphMetadata(m *types.EmailMetadata) *types.EmailMetadata {
	if m == nil {
		return nil
	}
	n := *m
	n.Protocol = strings.Clone(m.Protocol)
	n.MailFrom = strings.Clone(m.MailFrom)
	n.Subject = strings.Clone(m.Subject)
	n.MessageID = strings.Clone(m.MessageID)
	n.ContentType = strings.Clone(m.ContentType)
	n.Command = strings.Clone(m.Command)
	n.ResponseText = strings.Clone(m.ResponseText)
	n.AuthMethod = strings.Clone(m.AuthMethod)
	n.AuthUser = strings.Clone(m.AuthUser)
	n.SessionID = strings.Clone(m.SessionID)
	n.ServerBanner = strings.Clone(m.ServerBanner)
	n.ClientHelo = strings.Clone(m.ClientHelo)
	n.BodyPreview = strings.Clone(m.BodyPreview)
	n.IMAPTag = strings.Clone(m.IMAPTag)
	n.IMAPCommand = strings.Clone(m.IMAPCommand)
	n.IMAPMailbox = strings.Clone(m.IMAPMailbox)
	n.IMAPStatus = strings.Clone(m.IMAPStatus)
	n.POP3Command = strings.Clone(m.POP3Command)
	n.POP3Status = strings.Clone(m.POP3Status)
	n.RcptTo = make([]string, len(m.RcptTo))
	for i, v := range m.RcptTo {
		n.RcptTo[i] = strings.Clone(v)
	}
	n.IMAPFlags = make([]string, len(m.IMAPFlags))
	for i, v := range m.IMAPFlags {
		n.IMAPFlags[i] = strings.Clone(v)
	}
	return &n
}
