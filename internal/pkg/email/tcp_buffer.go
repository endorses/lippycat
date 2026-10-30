//go:build hunter || all

package email

import (
	"math"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

// MailSessionKey contains immutable local source facts and a canonical TCP tuple.
// It is not a display identifier or authorization/correlation-sharing policy.
type MailSessionKey struct {
	Scope            observationscope.Scope
	Flow             string
	PolicyGeneration uint64
}

type MailBufferSession struct {
	store           *MailBufferStore
	key             MailSessionKey
	id              uint64
	last            time.Time
	packets         []capture.PacketInfo
	queuedBytes     uint64
	heldPackets     int
	heldBytes       uint64
	workers, leases int
	contentBytes    int
	failed, ended   bool
	abortHook       func(string)
	hookCalled      bool
	failedReason    string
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
	reason  string
	packets uint64
	hook    func(string)
}

// MailBufferStore owns every generation and detached forwarding lease. No
// package-global buffer or reuse pool shares original packets across hunters.
// Packet/byte reservations include detached leases until Release, even after
// abort, expiry, generation replacement, EOF or shutdown.
type MailBufferStore struct {
	mu        sync.Mutex
	cfg       MailBufferConfig
	sessions  map[*MailBufferSession]struct{}
	nextID    uint64
	watermark time.Time
	closed    bool
	stats     EmailTCPBufferStats
	onLoss    func(string, uint64)
}

// EmailTCPBufferStats is an owner-local snapshot. TotalPackets/RetainedBytes
// include queued and in-flight originals. Pool fields remain zero: no reuse pool
// retains released packet references.
type EmailTCPBufferStats struct {
	ActiveBuffers        int    `json:"active_buffers"`
	TotalPackets         int    `json:"total_packets"`
	PoolSize             int    `json:"pool_size"`
	PoolAvailable        int    `json:"pool_available"`
	RetainedBytes        uint64 `json:"retained_bytes"`
	InFlightPackets      int    `json:"in_flight_packets"`
	InFlightBytes        uint64 `json:"in_flight_bytes"`
	InFlightContentBytes uint64 `json:"in_flight_content_bytes"`
	RejectedSessions     uint64 `json:"rejected_sessions"`
	RejectedPackets      uint64 `json:"rejected_packets"`
	ExpiredSessions      uint64 `json:"expired_sessions"`
	AbortedSessions      uint64 `json:"aborted_sessions"`
	LostPackets          uint64 `json:"lost_packets"`
	DiscardedPackets     uint64 `json:"discarded_packets"`
}

func NewMailBufferStore(cfg MailBufferConfig) (*MailBufferStore, error) {
	normalized, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	return &MailBufferStore{cfg: normalized, sessions: make(map[*MailBufferSession]struct{})}, nil
}
func (s *MailBufferStore) Config() MailBufferConfig { return s.cfg }
func (s *MailBufferStore) SetLossHandler(handler func(string, uint64)) {
	s.mu.Lock()
	s.onLoss = handler
	s.mu.Unlock()
}
func (s *MailBufferStore) unlockNotify(events []mailBufferLoss) {
	handler := s.onLoss
	s.mu.Unlock()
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
	if now.After(s.watermark) {
		s.watermark = now
	}
	return s.watermark
}
func (s *MailBufferStore) ownsLocked(session *MailBufferSession) bool {
	_, ok := s.sessions[session]
	return ok && session != nil && session.store == s
}
func mailKeyBytes(key MailSessionKey) uint64 {
	f := key.Scope.Facts()
	return uint64(len(key.Flow)) + uint64(len(f.NodeID)) + uint64(len(f.ProducerSessionID)) + uint64(len(f.CaptureEpoch)) + uint64(len(f.InterfaceName)) + uint64(len(f.InputFile)) + uint64(len(f.Layers))*42
}

func (s *MailBufferStore) Open(key MailSessionKey, now time.Time) *MailBufferSession {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	now = s.clockLocked(now)
	s.expireLocked(now, &events)
	if s.closed || len(s.sessions) >= s.cfg.MaxSessions || mailKeyBytes(key) > uint64(s.cfg.MaxContentBytes) || s.nextID == math.MaxUint64 {
		s.stats.RejectedSessions++

		return nil
	}
	s.nextID++
	key.Flow = strings.Clone(key.Flow)
	session := &MailBufferSession{store: s, key: key, id: s.nextID, last: now}
	s.sessions[session] = struct{}{}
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

func (s *MailBufferStore) Buffer(session *MailBufferSession, info capture.PacketInfo, now time.Time) bool {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	now = s.clockLocked(now)
	s.expireLocked(now, &events)
	if s.closed || !s.ownsLocked(session) || session.failed || session.ended || info.Packet == nil {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		events = append(events, mailBufferLoss{reason: "packet_refused", packets: 1})
		return false
	}
	if len(info.Interface) > observationscope.MaxIdentifierBytes || len(info.SourcePath) > observationscope.MaxIdentifierBytes {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "packet_metadata", &events)
		events[len(events)-1].packets++
		return false
	}
	size := uint64(len(info.Packet.Data()))
	if session.heldPackets >= s.cfg.MaxSessionPackets || s.stats.TotalPackets >= s.cfg.MaxPackets || size > s.cfg.MaxSessionBytes-session.heldBytes || size > s.cfg.MaxBytes-s.stats.RetainedBytes {
		s.stats.RejectedPackets++
		s.stats.LostPackets++
		s.abortLocked(session, "packet_limit", &events)
		// One failed-generation report includes both held originals and the
		// refused incoming packet; observers need not count a second abort.
		events[len(events)-1].packets++
		return false
	}
	// Detach raw decoder backing before an asynchronous parser/forwarder can
	// outlive the capture backend's reusable frame. Immutable provenance objects
	// remain shared; mutable metadata slices are detached.
	owned := append([]byte(nil), info.Packet.Data()...)
	var decoder gopacket.Decoder = info.LinkType
	if info.LinkType == 0 {
		decoder = gopacket.LayerTypePayload
		if layers := info.Packet.Layers(); len(layers) > 0 {
			decoder = layers[0].LayerType()
		}
	}
	packet := gopacket.NewPacket(owned, decoder, gopacket.DecodeOptions{NoCopy: true})
	if metadata := info.Packet.Metadata(); metadata != nil {
		*packet.Metadata() = *metadata
		packet.Metadata().AncillaryData = append([]any(nil), metadata.AncillaryData...)
	}
	info.Packet = packet
	info.Interface = strings.Clone(info.Interface)
	info.SourcePath = strings.Clone(info.SourcePath)
	session.packets = append(session.packets, info)
	session.queuedBytes += size
	session.heldPackets++
	session.heldBytes += size
	s.stats.TotalPackets++
	s.stats.RetainedBytes += size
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
	count := len(session.packets)
	session.heldPackets -= count
	session.heldBytes -= session.queuedBytes
	s.stats.TotalPackets -= count
	s.stats.RetainedBytes -= session.queuedBytes
	if lost {
		s.stats.LostPackets += uint64(count)
	} else {
		s.stats.DiscardedPackets += uint64(count)
	}
	clear(session.packets)
	session.packets = nil
	session.queuedBytes = 0
	return uint64(count)
}
func (s *MailBufferStore) retireLocked(session *MailBufferSession) {
	if !session.ended || session.workers != 0 || session.leases != 0 {
		return
	}
	s.dropQueuedLocked(session, false)
	delete(s.sessions, session)
	s.stats.ActiveBuffers--
}
func (s *MailBufferStore) abortLocked(session *MailBufferSession, reason string, events *[]mailBufferLoss) {
	if session.failed {
		return
	}
	session.failed = true
	if len(reason) > s.cfg.MaxContentBytes {
		reason = "session_aborted"
	}
	session.failedReason = strings.Clone(reason)
	var hook func(string)
	if session.abortHook != nil && !session.hookCalled {
		hook = session.abortHook
		session.hookCalled = true
	}
	s.stats.AbortedSessions++
	lost := s.dropQueuedLocked(session, true)
	*events = append(*events, mailBufferLoss{reason: reason, packets: lost, hook: hook})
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
	}
	s.mu.Unlock()
	if invoke {
		handler(reason)
	}
}

func (s *MailBufferStore) Discard(session *MailBufferSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownsLocked(session) {
		s.dropQueuedLocked(session, false)
	}
}
func (s *MailBufferStore) expireLocked(now time.Time, events *[]mailBufferLoss) {
	for session := range s.sessions {
		if !session.ended && !now.Before(session.last.Add(s.cfg.IdleTimeout)) {
			s.stats.ExpiredSessions++
			s.abortLocked(session, "session_expired", events)
			session.ended = true
			s.retireLocked(session)
		}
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
	for session := range s.sessions {
		s.abortLocked(session, "store_closed", &events)
		session.ended = true
		s.retireLocked(session)
	}
}
func (s *MailBufferStore) Close() { s.Clear() }
func (s *MailBufferStore) Stats() EmailTCPBufferStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// MailBufferLease owns detached original packets and their quota reservations.
// Abort does not revoke an already admitted external forwarding call; Release
// must run after that owner stops using both originals and associated content.
type MailBufferLease struct {
	store        *MailBufferStore
	session      *MailBufferSession
	packets      []capture.PacketInfo
	bytes        uint64
	contentBytes int
	once         sync.Once
}

func (s *MailBufferStore) Acquire(session *MailBufferSession, contentBytes int) *MailBufferLease {
	s.mu.Lock()
	var events []mailBufferLoss
	defer func() { s.unlockNotify(events) }()
	if !s.ownsLocked(session) || session.failed {
		return nil
	}
	if contentBytes < 0 || contentBytes > s.cfg.MaxContentBytes-session.contentBytes || uint64(max(0, contentBytes)) > math.MaxUint64-s.stats.InFlightContentBytes {
		s.abortLocked(session, "metadata_limit", &events)
		return nil
	}
	if len(session.packets) == 0 {
		return nil
	}
	lease := &MailBufferLease{store: s, session: session, packets: session.packets, bytes: session.queuedBytes, contentBytes: contentBytes}
	session.packets = nil
	session.queuedBytes = 0
	session.leases++
	session.contentBytes += contentBytes
	s.stats.InFlightPackets += len(lease.packets)
	s.stats.InFlightBytes += lease.bytes
	s.stats.InFlightContentBytes += uint64(contentBytes)
	return lease
}
func (l *MailBufferLease) Packets() []capture.PacketInfo {
	if l == nil {
		return nil
	}
	return l.packets
}
func (l *MailBufferLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		s := l.store
		s.mu.Lock()
		defer s.mu.Unlock()
		count := len(l.packets)
		s.stats.TotalPackets -= count
		s.stats.RetainedBytes -= l.bytes
		s.stats.InFlightPackets -= count
		s.stats.InFlightBytes -= l.bytes
		s.stats.InFlightContentBytes -= uint64(l.contentBytes)
		session := l.session
		session.heldPackets -= count
		session.heldBytes -= l.bytes
		session.leases--
		session.contentBytes -= l.contentBytes
		clear(l.packets)
		l.packets = nil
		s.retireLocked(session)
	})
}
