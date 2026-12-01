//go:build hunter || tap || all

package email

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
)

// MailSessionKey contains immutable local source facts and a canonical TCP tuple.
// It is not a display identifier or authorization/correlation-sharing policy.
type MailSessionKey struct {
	Scope                     observationscope.Scope
	CheckedEncapsulationScope observationscope.Scope `json:"-" yaml:"-"`
	Flow                      string
	PolicyGeneration          uint64
	// namespace is the immutable encoded native key shared by assembler and
	// generation owners. Low-level store-only keys need no encoded namespace.
	namespace string
}

type MailBufferSession struct {
	store                *MailBufferStore
	previous, next       *MailBufferSession
	registered           bool
	sessionBytes         uint64 // descriptor and retained identity text; outside contentBytes
	key                  MailSessionKey
	id                   uint64
	last                 time.Time
	packets              []capture.PacketInfo
	selections           []MailSelectionSnapshot
	queueBackingBytes    int // full allocation charge, including consumed graph prefixes
	queuedSelectionBytes int
	selectionBytes       int
	queuedBytes          uint64
	queuedMetadataBytes  uint64
	heldPackets          int
	heldBytes            uint64
	workers, leases      int
	admissions           int // pre-provider reservations pin the session
	publicationUnready   int
	publicationLive      *mailPublication
	metadataReservations int
	pageContexts         int
	graph                *mailOwnershipGraph // accessed under store.mu
	contentBytes         int
	failed, ended        bool
	abortHook            func(string)
	hookCalled           bool
	failedReason         string
	failedReasonBytes    int
	abortCallbacks       uint8 // at most the first notification and one late hook
}

func (s *MailBufferSession) ID() uint64 {
	if s == nil {
		return 0
	}
	return s.id
}
func (s *MailBufferSession) Key() MailSessionKey {
	if s == nil {
		return MailSessionKey{}
	}
	return s.key
}

type mailBufferLoss struct {
	callbackOwner *MailBufferSession // pins the session through callback execution
	reason        string
	packets       uint64
	hook          func(string)
}

// MailBufferStore owns every generation and detached forwarding lease. No
// package-global buffer or reuse pool shares original packets across hunters.
// Packet/byte reservations include detached leases until Release, even after
// abort, expiry, generation replacement, EOF or shutdown.
type MailBufferStore struct {
	mu                               sync.Mutex
	publicationOwner                 *EmailPacketProcessor
	publicationHead, publicationTail *mailPublication
	cfg                              MailBufferConfig
	sessions                         *MailBufferSession // intrusive registry; links are charged in each descriptor
	nextID                           uint64
	watermark                        time.Time
	watermarkKnown                   bool
	closed                           bool
	stats                            EmailTCPBufferStats
	onLoss                           func(string, uint64)
	selectionProvider                MailSelectionProvider
	selectionLifetime                *struct{ marker byte }
}

// EmailTCPBufferStats is an owner-local snapshot. TotalPackets counts queued and
// in-flight originals; RetainedBytes also includes logical selection evidence
// and scoped metadata reservations (including session and original source
// identity, and queue and lease backing capacity). RetainedSessionBytes identifies the session
// descriptor and immutable identity text subset of RetainedMetadataBytes; it uses
// session/aggregate bytes rather than contentBytes and persists until the final
// owner retires. The metadata/selection counters identify those portions.
// Detached content retains its separate InFlightContentBytes
// counter. Pool fields remain zero: no reuse pool retains packet references.
type EmailTCPBufferStats struct {
	ActiveBuffers           int    `json:"active_buffers"`
	TotalPackets            int    `json:"total_packets"`
	PoolSize                int    `json:"pool_size"`
	PoolAvailable           int    `json:"pool_available"`
	RetainedBytes           uint64 `json:"retained_bytes"`
	RetainedReassemblyBytes uint64 `json:"retained_reassembly_bytes"`
	RetainedReassemblyPages int    `json:"retained_reassembly_pages"`
	InFlightPackets         int    `json:"in_flight_packets"`
	InFlightBytes           uint64 `json:"in_flight_bytes"`
	RetainedMetadataBytes   uint64 `json:"retained_metadata_bytes"`
	RetainedSessionBytes    uint64 `json:"retained_session_bytes"`
	RetainedSelectionBytes  uint64 `json:"retained_selection_bytes"`
	InFlightSelectionBytes  uint64 `json:"in_flight_selection_bytes"`
	InFlightContentBytes    uint64 `json:"in_flight_content_bytes"`
	// Admission reservations precede the provider callback and original
	// admission. Their raw/source-identity/snapshot bytes are included in RetainedBytes; their
	// packet slots are excluded from TotalPackets until admission succeeds.
	InFlightAdmissionPackets int    `json:"in_flight_admission_packets"`
	InFlightAdmissionBytes   uint64 `json:"in_flight_admission_bytes"`
	// Graph gauges include live detached originals and closed graphs pinned by
	// publication leases. Owners count retained transaction summaries; links
	// count distinct original-to-owner edges, not classified byte ranges.
	GraphOriginals        int `json:"graph_originals"`
	GraphOwners           int `json:"graph_owners"`
	GraphUnresolvedOwners int `json:"graph_unresolved_owners"`
	GraphOwnerLinks       int `json:"graph_owner_links"`
	GraphRanges           int `json:"graph_ranges"`
	GraphLeases           int `json:"graph_leases"`
	// PendingSharedOriginals counts queued originals with at least two known
	// owners whose coverage is incomplete or at least one owner is unresolved.
	// A ready original waiting behind a predecessor is not pending by this
	// definition; an independently detached original is represented by leases.
	PendingSharedOriginals int                `json:"pending_shared_originals"`
	RejectedSessions       uint64             `json:"rejected_sessions"`
	RejectedPackets        uint64             `json:"rejected_packets"`
	ExpiredSessions        uint64             `json:"expired_sessions"`
	AbortedSessions        uint64             `json:"aborted_sessions"`
	LostPackets            uint64             `json:"lost_packets"`
	DiscardedPackets       uint64             `json:"discarded_packets"`
	AbortReasons           EmailTCPAbortStats `json:"abort_reasons"`
}

func NewMailBufferStore(cfg MailBufferConfig) (*MailBufferStore, error) {
	normalized, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	return &MailBufferStore{cfg: normalized}, nil
}
func (s *MailBufferStore) Config() MailBufferConfig { return s.cfg }

// SetSelectionProvider configures the immutable contribution boundary before retention.
func (s *MailBufferStore) SetSelectionProvider(provider MailSelectionProvider) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stats.TotalPackets != 0 || s.stats.InFlightAdmissionPackets != 0 {
		return fmt.Errorf("mail selection provider changed after retention")
	}
	s.selectionProvider = provider
	s.selectionLifetime = &struct{ marker byte }{}
	return nil
}
func (s *MailBufferStore) SetLossHandler(handler func(string, uint64)) {
	s.mu.Lock()
	s.onLoss = handler
	s.mu.Unlock()
}
func (s *MailBufferStore) unlockNotify(events []mailBufferLoss) {
	handler := s.onLoss
	s.mu.Unlock()
	if s.publicationOwner != nil {
		s.publicationOwner.requestPublication()
	}
	// Also release notifications skipped when an earlier callback panics.
	defer func() {
		for _, e := range events {
			if e.callbackOwner != nil {
				s.releaseAbortCallback(e.callbackOwner)
			}
		}
	}()
	for _, e := range events {
		if e.hook != nil {
			e.hook(e.reason)
		}
		if handler != nil {
			handler(e.reason, e.packets)
		}
	}
}
func (s *MailBufferStore) clockLocked(now time.Time) time.Time {
	if !s.watermarkKnown || now.After(s.watermark) {
		s.watermark = now
		s.watermarkKnown = true
	}
	return s.watermark
}
func (s *MailBufferStore) ownsLocked(session *MailBufferSession) bool {
	return session != nil && session.store == s && session.registered
}
func mailKeyBytes(key MailSessionKey) uint64 {
	return uint64(len(key.Flow)+len(key.namespace)) + uint64(key.Scope.RetainedTextBytes()+key.CheckedEncapsulationScope.RetainedTextBytes())
}

// mailSessionBytes covers the fixed descriptor and its retained immutable key
// text. Scope text is conservatively charged per session even when the caller
// also retains it. The fixed identity charge uses the session and aggregate byte
// envelopes, independently of the parser/proof MaxContentBytes envelope.
func mailSessionBytes(key MailSessionKey) uint64 {
	return uint64(unsafe.Sizeof(MailBufferSession{})) + mailKeyBytes(key)
}

func (s *MailBufferStore) Open(key MailSessionKey, now time.Time) *MailBufferSession {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	now = s.clockLocked(now)
	s.expireLocked(now, &events)
	sessionBytes := mailSessionBytes(key)
	if s.closed || s.stats.ActiveBuffers >= s.cfg.MaxSessions || mailKeyBytes(key) > uint64(s.cfg.MaxContentBytes) || s.nextID == math.MaxUint64 || sessionBytes > s.cfg.MaxSessionBytes || s.stats.RetainedBytes > s.cfg.MaxBytes || sessionBytes > s.cfg.MaxBytes-s.stats.RetainedBytes {
		s.stats.RejectedSessions++

		return nil
	}
	// Reserve the complete owned identity before cloning text or allocating its
	// descriptor. No fallible operation follows this locked preflight.
	s.stats.RetainedBytes += sessionBytes
	s.stats.RetainedMetadataBytes += sessionBytes
	s.stats.RetainedSessionBytes += sessionBytes
	s.nextID++
	key.Flow = strings.Clone(key.Flow)
	session := &MailBufferSession{store: s, key: key, id: s.nextID, last: now, registered: true, sessionBytes: sessionBytes, heldBytes: sessionBytes, next: s.sessions}
	if s.sessions != nil {
		s.sessions.previous = session
	}
	s.sessions = session
	s.stats.ActiveBuffers++
	return session
}

// Reject reports a refused incoming observation without allocating a session.
func (s *MailBufferStore) Reject(reason string, packets uint64) {
	s.mu.Lock()
	s.stats.RejectedPackets += packets
	s.stats.LostPackets += packets
	s.unlockNotify([]mailBufferLoss{{reason: reason, packets: packets}})
}

// mailQueueBackingSize covers both exact-capacity queue arrays. Keep checked
// arithmetic before make; consumed graph prefixes still pin the entire backing.
func mailQueueBackingSize(capacity int) (int, bool) {
	const slot = int(unsafe.Sizeof(capture.PacketInfo{})) + int(unsafe.Sizeof(MailSelectionSnapshot(nil)))
	if capacity < 0 || capacity > math.MaxInt/slot {
		return 0, false
	}
	return capacity * slot, true
}

func (s *MailBufferStore) releaseQueueBackingLocked(session *MailBufferSession) {
	clear(session.packets)
	clear(session.selections)
	session.packets = nil
	session.selections = nil
	s.releaseMetadataLocked(session, session.queueBackingBytes)
	session.queueBackingBytes = 0
}

func (s *MailBufferStore) growQueueLocked(session *MailBufferSession) bool {
	if len(session.packets) < cap(session.packets) {
		return true
	}
	if len(session.packets) == math.MaxInt {
		return false
	}
	capacity := len(session.packets) + 1
	// Deterministic doubling amortizes copies while keeping capacity within the
	// configured packet count. Replacement reserves old and new arrays together.
	if len(session.packets) > 0 && len(session.packets) <= math.MaxInt/2 {
		capacity = len(session.packets) * 2
	}
	capacity = min(capacity, s.cfg.MaxSessionPackets)
	bytes, ok := mailQueueBackingSize(capacity)
	if !ok || !s.metadataFitsLocked(session, bytes) {
		return false
	}
	s.chargeMetadataLocked(session, bytes)
	packets := make([]capture.PacketInfo, len(session.packets), capacity)
	selections := make([]MailSelectionSnapshot, len(session.selections), capacity)
	copy(packets, session.packets)
	copy(selections, session.selections)
	s.releaseQueueBackingLocked(session)
	session.packets, session.selections = packets, selections
	session.queueBackingBytes = bytes
	return true
}

func (s *MailBufferStore) Buffer(session *MailBufferSession, info capture.PacketInfo, now time.Time) bool {
	return s.buffer(session, info, now, false)
}

func (s *MailBufferStore) buffer(session *MailBufferSession, info capture.PacketInfo, now time.Time, originalOnly bool) bool {
	// Validate ownership and reserve the incoming raw span and source identity
	// before offering the remaining snapshot budget to a provider outside the lock.
	s.mu.Lock()
	var preEvents []mailBufferLoss
	now = s.clockLocked(now)
	s.expireLocked(now, &preEvents)
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended || info.Packet == nil {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.unlockNotify(append(preEvents, mailBufferLoss{reason: "packet_refused", packets: 1}))
		return false
	}
	metadataBytes, metadataOK := mailOriginalMetadataSize(info)
	if !metadataOK {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "packet_metadata", &preEvents)
		preEvents[len(preEvents)-1].packets++
		s.unlockNotify(preEvents)
		return false
	}
	rawBytes := uint64(len(info.Packet.Data()))
	ticketBytes := uint64(0)
	if s.publicationOwner != nil {
		ticketBytes = uint64(mailPublicationBytes)
	}
	if metadataBytes > math.MaxUint64-rawBytes || session.heldPackets >= s.cfg.MaxSessionPackets-session.admissions || s.stats.TotalPackets >= s.cfg.MaxPackets-s.stats.InFlightAdmissionPackets || rawBytes+metadataBytes > s.cfg.MaxSessionBytes-session.heldBytes || rawBytes+metadataBytes > s.cfg.MaxBytes-s.stats.RetainedBytes || ticketBytes > s.cfg.MaxSessionBytes-session.heldBytes-(rawBytes+metadataBytes) || ticketBytes > s.cfg.MaxBytes-s.stats.RetainedBytes-(rawBytes+metadataBytes) {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "packet_limit", &preEvents)
		preEvents[len(preEvents)-1].packets++
		s.unlockNotify(preEvents)
		return false
	}
	publication := s.beginPublicationLocked(session)
	if s.publicationOwner != nil && publication == nil {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "metadata_limit", &preEvents)
		preEvents[len(preEvents)-1].packets++
		s.unlockNotify(preEvents)
		return false
	}
	originalBytes := rawBytes + metadataBytes
	provider := s.selectionProvider
	providerLifetime := s.selectionLifetime
	limit := s.cfg.MaxContentBytes - session.selectionBytes - session.contentBytes
	sessionRemaining := s.cfg.MaxSessionBytes - session.heldBytes - originalBytes
	aggregateRemaining := s.cfg.MaxBytes - s.stats.RetainedBytes - originalBytes
	if uint64(limit) > sessionRemaining {
		limit = int(sessionRemaining)
	}
	if uint64(limit) > aggregateRemaining {
		limit = int(aggregateRemaining)
	}
	if provider == nil {
		limit = 0
	}
	// Pin raw/source-identity bytes and a packet slot before budget preflight.
	// Snapshot allocation obtains its own checked reservation below; no provider
	// callback runs under mu. Charges survive abort/EOF/Close until return.
	session.admissions++
	session.heldBytes += originalBytes
	s.stats.RetainedBytes += originalBytes
	s.stats.RetainedMetadataBytes += metadataBytes
	s.stats.InFlightAdmissionPackets++
	s.stats.InFlightAdmissionBytes += originalBytes
	s.unlockNotify(preEvents)
	var selection MailSelectionSnapshot
	budget := limit
	var budgetErr error
	if bounded, ok := provider.(MailSnapshotSelectionBudgetProvider); ok {
		budget, budgetErr = bounded.MailSnapshotSelectionBudget(info, limit)
	}
	s.mu.Lock()
	var events []mailBufferLoss
	snapshotReserved := 0
	reserved := true
	releaseAdmission := func() {
		if !reserved {
			return
		}
		reserved = false
		if publication != nil {
			q := publication.proof
			publication.proof = nil
			publication.selected = MailSelectedContribution{}
			publication.guard = nil
			publication.metadata = nil
			publication.snapshot = nil
			if q != nil && !q.released {
				q.released = true
				s.releaseMetadataLocked(session, q.bytes)
				q.bytes = 0
				session.metadataReservations--
			}
			s.removePublicationLocked(publication)
			publication = nil
		}
		session.admissions--
		session.heldBytes -= originalBytes
		s.stats.RetainedBytes -= originalBytes
		s.stats.RetainedMetadataBytes -= metadataBytes
		s.releaseMetadataLocked(session, snapshotReserved)
		s.stats.InFlightAdmissionPackets--
		s.stats.InFlightAdmissionBytes -= originalBytes + uint64(snapshotReserved)
	}
	defer func() {
		selection = nil
		releaseAdmission()
		s.retireLocked(session)
		s.unlockNotify(events)
	}()
	now = s.clockLocked(now)
	s.expireLocked(now, &events)
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended || info.Packet == nil {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		events = append(events, mailBufferLoss{reason: "packet_refused", packets: 1})
		return false
	}
	if providerLifetime != s.selectionLifetime || budgetErr != nil || budget < 0 || budget > limit || !s.metadataFitsLocked(session, budget) {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "selection_limit", &events)
		events[len(events)-1].packets++
		return false
	}
	limit = budget
	snapshotReserved = budget
	s.chargeMetadataLocked(session, budget)
	s.stats.InFlightAdmissionBytes += uint64(budget)
	s.unlockNotify(events)
	events = nil
	var selectionErr error
	if provider != nil {
		selection, selectionErr = provider.SnapshotMailSelection(info, limit)
	}
	selectionBytes := 0
	if selection != nil {
		selectionBytes = selection.Bytes()
	}
	s.mu.Lock()
	now = s.clockLocked(now)
	s.expireLocked(now, &events)
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		events = append(events, mailBufferLoss{reason: "packet_refused", packets: 1})
		return false
	}
	if providerLifetime != s.selectionLifetime || selectionErr != nil || provider != nil && selection == nil || selectionBytes < 0 || selectionBytes > limit || selectionBytes > s.cfg.MaxContentBytes-session.selectionBytes-session.contentBytes+limit {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "selection_limit", &events)
		events[len(events)-1].packets++
		return false
	}
	size := originalBytes + uint64(selectionBytes)
	if session.heldPackets > s.cfg.MaxSessionPackets-session.admissions || s.stats.TotalPackets > s.cfg.MaxPackets-s.stats.InFlightAdmissionPackets || size > s.cfg.MaxSessionBytes-session.heldBytes+originalBytes+uint64(limit) || size > s.cfg.MaxBytes-s.stats.RetainedBytes+originalBytes+uint64(limit) {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "packet_limit", &events)
		// One failed-generation report includes both held originals and the
		// refused incoming packet; observers need not count a second abort.
		events[len(events)-1].packets++
		return false
	}
	// Return unused provider headroom before queue growth. The immutable
	// snapshot has an exact retained size; keeping its full offered budget here
	// would starve ordinary admission even when both allocations fit together.
	if snapshotReserved > selectionBytes {
		excess := snapshotReserved - selectionBytes
		s.releaseMetadataLocked(session, excess)
		s.stats.InFlightAdmissionBytes -= uint64(excess)
		snapshotReserved = selectionBytes
	}
	// Freeze independent proof before this record becomes visible to parser
	// callbacks. Admission and snapshot reservations remain pinned across calls.
	if publication != nil {
		s.unlockNotify(events)
		events = nil
		prepareErr := s.publicationOwner.prepareIndependentPublication(session, info, selection, publication, originalOnly)
		s.mu.Lock()
		if prepareErr != nil || s.closed || session.failed || session.ended || providerLifetime != s.selectionLifetime {
			s.stats.RejectedPackets++
			s.stats.LostPackets++
			if !session.failed {
				s.abortLocked(session, "selection_limit", &events)
				events[len(events)-1].packets++
			} else {
				events = append(events, mailBufferLoss{reason: "packet_refused", packets: 1})
			}
			return false
		}
	}
	// Queue backing is reserved while original and snapshot admission remain pinned.
	// Failure cannot allocate a replacement or hide the old backing charge.
	if !s.growQueueLocked(session) {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "queue_limit", &events)
		events[len(events)-1].packets++
		return false
	}
	// Clone while original metadata, snapshot and queue backing remain reserved.
	// Then transfer those existing charges to queue ownership without a gap.
	info = cloneMailOriginal(info, originalBytes, metadataBytes)
	if publication != nil {
		publication.packet = info.Packet
		if publication.independent {
			publication.info = info
			publication.ready = true
			session.publicationUnready--
		}
	}
	reserved = false
	session.admissions--
	s.stats.InFlightAdmissionPackets--
	s.stats.InFlightAdmissionBytes -= originalBytes + uint64(snapshotReserved)
	// Snapshot evidence changes from temporary metadata to retained selection;
	// original metadata stays charged and neither transfer changes total bytes.
	session.contentBytes -= snapshotReserved
	s.stats.RetainedMetadataBytes -= uint64(snapshotReserved)
	session.packets = append(session.packets, info)
	session.selections = append(session.selections, selection)
	session.queuedSelectionBytes += selectionBytes
	session.selectionBytes += selectionBytes
	s.stats.RetainedSelectionBytes += uint64(selectionBytes)
	session.queuedBytes += size
	session.queuedMetadataBytes += metadataBytes
	session.heldPackets++
	s.stats.TotalPackets++
	if now.After(session.last) {
		session.last = now
	}
	return true
}

func (s *MailBufferStore) WorkerStart(session *MailBufferSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended {
		return false
	}
	if session.workers == math.MaxInt {
		return false
	}
	session.workers++
	return true
}
func (s *MailBufferStore) WorkerDone(session *MailBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ownsLocked(session) {
		return
	}
	if session.workers > 0 {
		session.workers--
	}
	s.retireLocked(session)
}
func (s *MailBufferStore) End(session *MailBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ownsLocked(session) {
		return
	}
	session.ended = true
	s.retireLocked(session)
}

func (s *MailBufferStore) dropQueuedLocked(session *MailBufferSession, lost bool) uint64 {
	deferred := mailDeferredRaw{}
	for i, packet := range session.packets {
		deferred.add(s.deferIndependentRawLocked(session, packet, session.selections[i], true))
	}
	count := len(session.packets)
	for _, packet := range session.packets {
		s.discardPublicationLocked(session, packet.Packet)
	}
	session.heldPackets -= count - deferred.count
	session.heldBytes -= session.queuedBytes - deferred.bytes
	s.stats.TotalPackets -= count - deferred.count
	s.stats.RetainedBytes -= session.queuedBytes - deferred.bytes
	s.stats.RetainedMetadataBytes -= session.queuedMetadataBytes - deferred.metadata
	session.queuedMetadataBytes = 0
	if lost {
		s.stats.LostPackets += uint64(count - deferred.protected)
	} else {
		s.stats.DiscardedPackets += uint64(count - deferred.protected)
	}
	s.stats.RetainedSelectionBytes -= uint64(session.queuedSelectionBytes - deferred.selection)
	session.selectionBytes -= session.queuedSelectionBytes - deferred.selection
	session.queuedSelectionBytes = 0
	s.releaseQueueBackingLocked(session)
	session.queuedBytes = 0
	return uint64(count - deferred.protected)
}
func (s *MailBufferStore) retireLocked(session *MailBufferSession) {
	if !session.registered || !session.ended || session.workers != 0 || session.leases != 0 || session.admissions != 0 || session.abortCallbacks != 0 || session.pageContexts != 0 {
		return
	}
	// Native framing is joined. Retire parser-only queue ownership even when
	// an independently selected original or its producer proof still pins custody.
	if s.publicationOwner != nil && (session.graph == nil || session.graph.closed) {
		s.dropQueuedLocked(session, false)
	}
	if session.metadataReservations != session.publicationUnready {
		return
	}
	s.dropQueuedLocked(session, false)
	if session.previous != nil {
		session.previous.next = session.next
	} else {
		s.sessions = session.next
	}
	if session.next != nil {
		session.next.previous = session.previous
	}
	session.previous, session.next = nil, nil
	session.registered = false
	s.releaseMetadataLocked(session, session.failedReasonBytes)
	session.failedReason, session.failedReasonBytes = "", 0
	session.heldBytes -= session.sessionBytes
	s.stats.RetainedBytes -= session.sessionBytes
	s.stats.RetainedMetadataBytes -= session.sessionBytes
	s.stats.RetainedSessionBytes -= session.sessionBytes
	session.sessionBytes = 0
	s.stats.ActiveBuffers--
}

// mailStaticAbortReason returns canonical literals, never caller-owned text.
func mailStaticAbortReason(reason string) string {
	switch reason {
	case "packet_limit":
		return "packet_limit"
	case "queue_limit":
		return "queue_limit"
	case "metadata_limit":
		return "metadata_limit"
	case "selection_limit":
		return "selection_limit"
	case "ownership_limit":
		return "ownership_limit"
	case "worker_limit":
		return "worker_limit"
	case "integrity":
		return "integrity"
	case "ownership_invalid":
		return "ownership_invalid"
	case "selection_invalid":
		return "selection_invalid"
	case "transaction_boundary":
		return "transaction_boundary"
	case "parser_end":
		return "parser_end"
	case "session_expired":
		return "session_expired"
	case "store_closed":
		return "store_closed"
	case "forwarder_unavailable":
		return "forwarder_unavailable"
	case "packet_metadata":
		return "packet_metadata"
	case "session_aborted":
		return "session_aborted"
	default:
		return ""
	}
}

func (s *MailBufferStore) abortLocked(session *MailBufferSession, reason string, events *[]mailBufferLoss) {
	if session.failed {
		return
	}
	session.failed = true
	// Classify the actual first cause before legacy callback text bounding.
	s.stats.AbortReasons.record(reason)
	// Reserve the first callback reason against the still-live owners before
	// cloning it or reclaiming queued originals and graph metadata. Capacity
	// freed by this abort cannot retroactively authorize retained caller text.
	if len(reason) > s.cfg.MaxContentBytes {
		reason = "session_aborted"
	}
	if fixed := mailStaticAbortReason(reason); fixed != "" {
		reason = fixed
		session.failedReason = fixed
	} else if !s.metadataFitsLocked(session, len(reason)) {
		reason = "session_aborted"
		session.failedReason = reason // static fallback needs no retained allocation
	} else {
		s.chargeMetadataLocked(session, len(reason))
		session.failedReasonBytes = len(reason)
		session.failedReason = strings.Clone(reason)
		reason = session.failedReason
	}
	if session.graph != nil {
		session.graph.close()
	}
	var hook func(string)
	if session.abortHook != nil && !session.hookCalled {
		hook = session.abortHook
		session.hookCalled = true
	}
	s.stats.AbortedSessions++
	lost := s.dropQueuedLocked(session, true)
	// Detached leases, including those still inside selection callbacks, await
	// global publisher admission. The active publisher is already unlinked;
	// provisional admissions have no packet and independent authority survives.
	for r := s.publicationHead; r != nil; r = r.next {
		if r.session == session && r.packet != nil && !r.independent {
			r.lossCounted = true
			lost++
			s.stats.LostPackets++
		}
	}
	session.abortCallbacks++
	*events = append(*events, mailBufferLoss{callbackOwner: session, reason: reason, packets: lost, hook: hook})
}

// AbortWithIncoming includes originals rejected by native preflight before raw
// Buffer admission. One report covers the generation and the known input loss.
func (s *MailBufferStore) AbortWithIncoming(session *MailBufferSession, reason string, incoming uint64) {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	s.stats.RejectedPackets += incoming
	s.stats.LostPackets += incoming
	if s.ownsLocked(session) && !session.failed {
		s.abortLocked(session, reason, &events)
		events[len(events)-1].packets += incoming
	} else {
		events = append(events, mailBufferLoss{reason: reason, packets: incoming})
	}
}

func (s *MailBufferStore) Abort(session *MailBufferSession, reason string) {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	if s.ownsLocked(session) {
		s.abortLocked(session, reason, &events)
	}
}

// SetAbortHandler installs the generation's nonblocking cancellation hook.
// It runs outside the store lock once, including registration after failure.
func (s *MailBufferStore) SetAbortHandler(session *MailBufferSession, handler func(string)) {
	s.mu.Lock()
	if !s.ownsLocked(session) {
		s.mu.Unlock()
		return
	}
	session.abortHook = handler
	invoke := session.failed && !session.hookCalled && handler != nil
	reason := session.failedReason
	if invoke {
		session.hookCalled = true
		session.abortCallbacks++
	}
	s.mu.Unlock()
	if invoke {
		defer s.releaseAbortCallback(session)
		handler(reason)
	}
}

// Only the first abort notification and its once-only hook can acquire these
// pins. Neither callback runs with the store lock held.
func (s *MailBufferStore) releaseAbortCallback(session *MailBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session.abortCallbacks--
	s.retireLocked(session)
}

func (s *MailBufferStore) Discard(session *MailBufferSession) { s.DiscardMatching(session, nil) }

// DiscardMatching drops matching queued contributions without touching later
// transaction originals or detached leases. A nil predicate matches all.
func (s *MailBufferStore) DiscardMatching(session *MailBufferSession, match func(capture.PacketInfo) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ownsLocked(session) {
		return
	}
	if match == nil {
		s.dropQueuedLocked(session, false)
		return
	}
	packets := session.packets[:0]
	selections := session.selections[:0]
	count, selectionBytes := 0, 0
	var bytes, metadataBytes uint64
	for i, packet := range session.packets {
		selection := session.selections[i]
		if match(packet) {
			s.discardPublicationLocked(session, packet.Packet)
			count++
			bytes += mailOriginalBytes(packet.Packet)
			metadataBytes += mailOriginalMetadataBytes(packet.Packet)
			if selection != nil {
				selectionBytes += selection.Bytes()
				bytes += uint64(selection.Bytes())
			}
		} else {
			packets = append(packets, packet)
			selections = append(selections, selection)
		}
	}
	clear(session.packets[len(packets):])
	clear(session.selections[len(selections):])
	session.packets = packets
	session.selections = selections
	if len(packets) == 0 {
		s.releaseQueueBackingLocked(session)
	}
	session.queuedBytes -= bytes
	session.queuedMetadataBytes -= metadataBytes
	s.stats.RetainedMetadataBytes -= metadataBytes
	session.heldBytes -= bytes
	session.heldPackets -= count
	session.queuedSelectionBytes -= selectionBytes
	session.selectionBytes -= selectionBytes
	s.stats.RetainedBytes -= bytes
	s.stats.TotalPackets -= count
	s.stats.RetainedSelectionBytes -= uint64(selectionBytes)
	s.stats.DiscardedPackets += uint64(count)
}
func (s *MailBufferStore) expireLocked(now time.Time, events *[]mailBufferLoss) {
	for session := s.sessions; session != nil; {
		next := session.next
		if !session.ended && !now.Before(session.last.Add(s.cfg.IdleTimeout)) {
			s.stats.ExpiredSessions++
			s.abortLocked(session, "session_expired", events)
			session.ended = true
			s.retireLocked(session)
		}
		session = next
	}
}
func (s *MailBufferStore) Expire(now time.Time) {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	s.expireLocked(s.clockLocked(now), &events)
}
func (s *MailBufferStore) Clear() {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	s.closed = true
	for session := s.sessions; session != nil; {
		next := session.next
		s.abortLocked(session, "store_closed", &events)
		session.ended = true
		s.retireLocked(session)
		session = next
	}
}
func (s *MailBufferStore) Close() { s.Clear() }
func (s *MailBufferStore) Stats() EmailTCPBufferStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := s.stats
	// Walk only retained, quota-bounded descriptors. This allocates no snapshot
	// maps and keeps packet contents, transaction IDs and metadata private.
	for session := s.sessions; session != nil; session = session.next {
		g := session.graph
		if g == nil {
			continue
		}
		stats.GraphLeases += g.leases
		for owner := g.owners; owner != nil; owner = owner.next {
			stats.GraphOwners++
			if !owner.resolved {
				stats.GraphUnresolvedOwners++
			}
		}
		for original := g.live; original != nil; original = original.liveNext {
			stats.GraphOriginals++
			owners := 0
			pending := original.covered != original.end
			for edge := original.edges; edge != nil; edge = edge.next {
				owners++
				stats.GraphOwnerLinks++
				pending = pending || !edge.owner.resolved
			}
			for r := original.ranges; r != nil; r = r.next {
				stats.GraphRanges++
			}
			if !original.leased && owners >= 2 && pending {
				stats.PendingSharedOriginals++
			}
		}
	}
	return stats
}

// MailMetadataReservation pins owner-scoped metadata and its session until
// Release. It never invokes loss or cancellation callbacks, so callers may use
// it while holding protocol state locks. All methods serialize through store.mu.
type MailMetadataReservation struct {
	store    *MailBufferStore
	session  *MailBufferSession
	bytes    int
	released bool
}

func (s *MailBufferStore) metadataFitsLocked(session *MailBufferSession, bytes int) bool {
	if bytes < 0 || bytes > s.cfg.MaxContentBytes-session.contentBytes-session.selectionBytes {
		return false
	}
	return session.heldBytes <= s.cfg.MaxSessionBytes && s.stats.RetainedBytes <= s.cfg.MaxBytes && uint64(bytes) <= s.cfg.MaxSessionBytes-session.heldBytes && uint64(bytes) <= s.cfg.MaxBytes-s.stats.RetainedBytes
}
func (s *MailBufferStore) chargeMetadataLocked(session *MailBufferSession, bytes int) {
	session.contentBytes += bytes
	session.heldBytes += uint64(bytes)
	s.stats.RetainedBytes += uint64(bytes)
	s.stats.RetainedMetadataBytes += uint64(bytes)
}
func (s *MailBufferStore) releaseMetadataLocked(session *MailBufferSession, bytes int) {
	session.contentBytes -= bytes
	session.heldBytes -= uint64(bytes)
	s.stats.RetainedBytes -= uint64(bytes)
	s.stats.RetainedMetadataBytes -= uint64(bytes)
}

// ReserveMetadata accepts a nonnegative initial size. Zero creates a pinned,
// growable reservation. Refusal leaves state untouched and runs no callbacks.
func (s *MailBufferStore) ReserveMetadata(session *MailBufferSession, bytes int) *MailMetadataReservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended || session.metadataReservations == math.MaxInt || !s.metadataFitsLocked(session, bytes) {
		return nil
	}
	reservation := &MailMetadataReservation{store: s, session: session, bytes: bytes}
	s.chargeMetadataLocked(session, bytes)
	session.metadataReservations++
	return reservation
}

// ReservePublicationMetadata reserves an exact preflight proof budget before
// the selector allocates. A detached lease permits normal EOF publication;
// failed and closed owners refuse new reservations.
func (s *MailBufferStore) ReservePublicationMetadata(session *MailBufferSession, bytes int) *MailMetadataReservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended && session.workers == 0 && session.leases == 0 || session.metadataReservations == math.MaxInt || !s.metadataFitsLocked(session, bytes) {
		return nil
	}
	reservation := &MailMetadataReservation{store: s, session: session, bytes: bytes}
	s.chargeMetadataLocked(session, bytes)
	session.metadataReservations++
	return reservation
}

// Grow adds a nonnegative amount while the owner is live. An existing
// reservation may grow after End while parser workers are still draining. It
// refuses changes after the last worker exits, Abort, Close or Release.
func (r *MailMetadataReservation) Grow(extra int) bool {
	if r == nil || r.store == nil {
		return false
	}
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.released || s.closed || !s.ownsLocked(r.session) || r.session.failed || r.session.ended && r.session.workers == 0 || extra < 0 || extra > math.MaxInt-r.bytes || !s.metadataFitsLocked(r.session, extra) {
		return false
	}
	s.chargeMetadataLocked(r.session, extra)
	r.bytes += extra
	return true
}

// Shrink releases a nonnegative amount without closing the reservation. It
// works after End, Abort or Close; invalid amounts and released handles refuse.
func (r *MailMetadataReservation) Shrink(bytes int) bool {
	if r == nil || r.store == nil {
		return false
	}
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.released || bytes < 0 || bytes > r.bytes {
		return false
	}
	s.releaseMetadataLocked(r.session, bytes)
	r.bytes -= bytes
	return true
}

// Release drops the remaining metadata charge and session pin exactly once.
func (r *MailMetadataReservation) Release() {
	if r == nil || r.store == nil {
		return
	}
	s := r.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.released {
		return
	}
	r.released = true
	s.releaseMetadataLocked(r.session, r.bytes)
	r.bytes = 0
	r.session.metadataReservations--
	s.retireLocked(r.session)
}

// MailBufferLease owns detached original packets and their quota reservations.
// Abort does not revoke an already admitted external forwarding call; Release
// must run after that owner stops using both originals and associated content.
type MailBufferLease struct {
	store              *MailBufferStore
	session            *MailBufferSession
	packets            []capture.PacketInfo
	selections         []MailSelectionSnapshot
	common             MailSelectionSnapshot
	selectionBytes     int
	bytes              uint64
	metadataBytes      uint64
	contentBytes       int
	backingBytes       int // legacy lease descriptor and exact-capacity detached arrays
	once               sync.Once
	publicationMu      sync.Mutex
	publicationRefs    int
	publicationRelease bool
}

func (s *MailBufferStore) Acquire(session *MailBufferSession, contentBytes int) *MailBufferLease {
	return s.AcquireMatching(session, contentBytes, nil)
}

// AcquireMatching detaches only original packets belonging to this completion.
// match must be a pure, nonblocking predicate over immutable packet facts.
func (s *MailBufferStore) AcquireMatching(session *MailBufferSession, contentBytes int, match func(capture.PacketInfo) bool) *MailBufferLease {
	return s.AcquireClassified(session, contentBytes, match, nil)
}

// AcquireClassified preserves original queue order while computing common
// message evidence only from contributors. Other selected originals retain their
// independent snapshots; control bytes cannot change a message's proof lifetime.
// Header-only originals preceding a contributor in the classified queue prefix
// join the same lease without contributing message evidence.
// Both predicates must be pure and nonblocking over immutable capture facts.
func (s *MailBufferStore) AcquireClassified(session *MailBufferSession, contentBytes int, match, contributes func(capture.PacketInfo) bool) *MailBufferLease {
	return s.acquireClassified(session, contentBytes, match, contributes, false)
}

// AcquireReadyPrefix detaches only consecutive independent originals at the
// queue head. A pending message or unclassified original blocks later records;
// no message contribution evidence is discarded to permit early publication.
func (s *MailBufferStore) AcquireReadyPrefix(session *MailBufferSession, ready func(capture.PacketInfo) bool) *MailBufferLease {
	return s.acquireClassified(session, 0, ready, func(capture.PacketInfo) bool { return false }, true)
}

func (s *MailBufferStore) acquireClassified(session *MailBufferSession, contentBytes int, match, contributes func(capture.PacketInfo) bool, prefix bool) *MailBufferLease {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	if !s.ownsLocked(session) || session.failed {
		return nil
	}
	if session.leases == math.MaxInt {
		s.abortLocked(session, "queue_limit", &events)
		return nil
	}
	if prefix && len(session.packets) > 0 && match != nil && !match(session.packets[0]) {
		return nil
	}
	if contentBytes < 0 || contentBytes > s.cfg.MaxContentBytes-session.contentBytes-session.selectionBytes || uint64(max(0, contentBytes)) > math.MaxUint64-s.stats.InFlightContentBytes {
		s.abortLocked(session, "metadata_limit", &events)
		return nil
	}
	var common MailSelectionSnapshot
	var selectedBytes, metadataBytes uint64
	selectionBytes := 0
	lastContributor := -1
	if !prefix && contributes != nil {
		for i, packet := range session.packets {
			tcp, ok := packet.Packet.TransportLayer().(*layers.TCP)
			header := ok && len(tcp.Payload) == 0
			if match != nil && !match(packet) && !header {
				break // future or unavailable payload fences the ordered prefix
			}
			if contributes(packet) {
				lastContributor = i
			}
		}
	}
	// Count before allocating. Predicates are pure over immutable facts, so
	// both passes classify the same exact array lengths without temporary slices.
	selected := func(i int, packet capture.PacketInfo) bool {
		if i < lastContributor {
			tcp, ok := packet.Packet.TransportLayer().(*layers.TCP)
			if ok && len(tcp.Payload) == 0 {
				return true
			}
		}
		return match == nil || match(packet)
	}
	selectedCount := 0
	for i, packet := range session.packets {
		if selected(i, packet) {
			selectedCount++
		} else if prefix {
			break
		}
	}
	if selectedCount == 0 {
		return nil
	}
	arrayBytes, ok := mailQueueBackingSize(len(session.packets))
	const descriptorBytes = int(unsafe.Sizeof(MailBufferLease{}))
	if !ok || arrayBytes > math.MaxInt-descriptorBytes || !s.metadataFitsLocked(session, arrayBytes+descriptorBytes) {
		s.abortLocked(session, "queue_limit", &events)
		return nil
	}
	backingBytes := arrayBytes + descriptorBytes
	s.chargeMetadataLocked(session, backingBytes)
	committed := false
	commonReserved := 0
	defer func() {
		if !committed {
			s.releaseMetadataLocked(session, backingBytes+commonReserved)
		}
	}()
	packets := make([]capture.PacketInfo, 0, selectedCount)
	selections := make([]MailSelectionSnapshot, 0, selectedCount)
	remaining := make([]capture.PacketInfo, 0, len(session.packets)-selectedCount)
	remainingSelections := make([]MailSelectionSnapshot, 0, len(session.packets)-selectedCount)
	stopped := false
	for i, packet := range session.packets {
		selection := session.selections[i]
		bridge := false
		if i < lastContributor {
			tcp, ok := packet.Packet.TransportLayer().(*layers.TCP)
			bridge = ok && len(tcp.Payload) == 0
		}
		if stopped || !bridge && match != nil && !match(packet) {
			if prefix {
				stopped = true
			}
			remaining = append(remaining, packet)
			remainingSelections = append(remainingSelections, selection)
			continue
		}
		packets = append(packets, packet)
		selections = append(selections, selection)
		selectedBytes += mailOriginalBytes(packet.Packet)
		metadataBytes += mailOriginalMetadataBytes(packet.Packet)
		if selection != nil {
			selectionBytes += selection.Bytes()
			selectedBytes += uint64(selection.Bytes())
			if contributes != nil && !contributes(packet) {
				continue
			}
			previous := common
			if previous == nil {
				previous = selection
			}
			// Even the first contributor needs an independent common snapshot.
			// Keep the previous result charged while the pure intersection builds
			// its replacement; its representation cannot exceed either input.
			bound := min(previous.Bytes(), selection.Bytes())
			if bound < 0 || bound > s.cfg.MaxContentBytes-session.contentBytes-session.selectionBytes-contentBytes || !s.metadataFitsLocked(session, bound) {
				s.abortLocked(session, "selection_limit", &events)
				return nil
			}
			s.chargeMetadataLocked(session, bound)
			merged, err := previous.Intersect(selection, bound)
			if err != nil || merged == nil || merged.Bytes() < 0 || merged.Bytes() > bound {
				s.releaseMetadataLocked(session, bound)
				s.abortLocked(session, "selection_limit", &events)
				return nil
			}
			mergedBytes := merged.Bytes()
			s.releaseMetadataLocked(session, bound-mergedBytes+commonReserved)
			commonReserved = mergedBytes
			common = merged
		}
	}
	if len(packets) == 0 {
		return nil
	}
	commonBytes := commonReserved
	lease := &MailBufferLease{store: s, session: session, packets: packets, selections: selections, common: common, bytes: selectedBytes + uint64(commonBytes), metadataBytes: metadataBytes, selectionBytes: selectionBytes + commonBytes, contentBytes: contentBytes, backingBytes: descriptorBytes}
	s.releaseQueueBackingLocked(session)
	detachedBytes, _ := mailQueueBackingSize(selectedCount)
	lease.backingBytes += detachedBytes
	session.queueBackingBytes = arrayBytes - detachedBytes
	committed = true
	session.packets = remaining
	session.selections = remainingSelections
	session.queuedBytes -= selectedBytes
	session.queuedMetadataBytes -= metadataBytes
	session.queuedSelectionBytes -= selectionBytes
	session.leases++
	// Transfer the already reserved common result from temporary metadata to
	// the lease's selection custody without adding a second retained charge.
	session.contentBytes += contentBytes - commonBytes
	session.selectionBytes += commonBytes
	s.stats.RetainedMetadataBytes -= uint64(commonBytes)
	s.stats.RetainedSelectionBytes += uint64(commonBytes)
	s.stats.InFlightPackets += len(packets)
	s.stats.InFlightBytes += lease.bytes
	s.stats.InFlightSelectionBytes += uint64(lease.selectionBytes)
	s.stats.InFlightContentBytes += uint64(contentBytes)
	return lease
}

// Selection returns the packet-local and completion-common immutable evidence.
func (l *MailBufferLease) Selection(index int) (MailSelectionSnapshot, MailSelectionSnapshot) {
	if l == nil || index < 0 || index >= len(l.selections) {
		return nil, nil
	}
	return l.selections[index], l.common
}
func (l *MailBufferLease) Packets() []capture.PacketInfo {
	if l == nil {
		return nil
	}
	return l.packets
}

// Discard records an intentional non-match once for this detached original.
// The quota reservation remains owned by the lease until Release, including
// while another contribution is blocked in an external forwarding call.
func (l *MailBufferLease) Discard(index int) {
	if l == nil {
		return
	}
	s := l.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if index < 0 || index >= len(l.packets) || l.packets[index].Packet == nil {
		return
	}
	if s.independentPublicationLocked(l.session, l.packets[index].Packet) != nil {
		return
	}
	s.discardPublicationLocked(l.session, l.packets[index].Packet)
	l.packets[index] = capture.PacketInfo{}
	l.selections[index] = nil
	s.stats.DiscardedPackets++
}

func (l *MailBufferLease) Release() {
	if l == nil {
		return
	}
	l.publicationMu.Lock()
	l.publicationRelease = true
	if l.publicationRefs != 0 {
		l.publicationMu.Unlock()
		return
	}
	l.publicationMu.Unlock()
	l.once.Do(func() {
		s := l.store
		s.mu.Lock()
		defer s.mu.Unlock()
		deferred := mailDeferredRaw{}
		for i, packet := range l.packets {
			deferred.add(s.deferIndependentRawLocked(l.session, packet, l.selections[i], false))
		}
		count := len(l.packets)
		s.stats.TotalPackets -= count - deferred.count
		s.stats.RetainedBytes -= l.bytes - deferred.bytes
		s.stats.RetainedMetadataBytes -= l.metadataBytes - deferred.metadata
		s.releaseMetadataLocked(l.session, l.backingBytes)
		l.backingBytes = 0
		s.stats.InFlightPackets -= count - deferred.count
		s.stats.InFlightBytes -= l.bytes - deferred.bytes
		s.stats.InFlightContentBytes -= uint64(l.contentBytes)
		s.stats.RetainedSelectionBytes -= uint64(l.selectionBytes - deferred.selection)
		s.stats.InFlightSelectionBytes -= uint64(l.selectionBytes - deferred.selection)
		session := l.session
		session.heldPackets -= count - deferred.count
		session.heldBytes -= l.bytes - deferred.bytes
		session.leases--
		session.contentBytes -= l.contentBytes
		session.selectionBytes -= l.selectionBytes - deferred.selection
		for _, packet := range l.packets {
			s.discardPublicationLocked(session, packet.Packet)
		}
		clear(l.packets)
		l.packets = nil
		clear(l.selections)
		l.selections = nil
		l.common = nil
		s.retireLocked(session)
	})
}
