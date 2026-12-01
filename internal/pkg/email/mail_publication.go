//go:build hunter || tap || all

package email

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// One charged ticket is inserted before native Buffer calls an external policy
// provider. Ready tickets own existing raw/graph leases, not another raw copy.
// Legacy standalone stores have no publication owner and retain their old API.
type mailPublication struct {
	previous, next                     *mailPublication
	session                            *MailBufferSession
	liveNext                           *mailPublication
	independent, published, rawRetired bool
	lossCounted                        bool
	snapshot                           MailSelectionSnapshot
	rawBytes, rawMetadata              uint64
	rawSelection                       int
	packet                             gopacket.Packet
	ready                              bool
	info                               capture.PacketInfo
	metadata                           *data.PacketMetadata
	selected                           MailSelectedContribution
	guard                              func() bool
	proof                              *MailMetadataReservation
	release                            func()
}

// Fixed environments for the local-lifetime/semantic guard and the shared
// legacy-lease once-release are charged with their ticket. Captured message
// text and raw arrays remain charged to the existing graph/raw lease.
type mailPublicationCaptures struct {
	once     sync.Once
	lease    *MailBufferLease
	handler  *EmailHunterHandler
	session  *MailBufferSession
	lifetime *mailLocalFilterLifetime
	current  func() bool
	metadata data.PacketMetadata
}

const mailPublicationBytes = int(unsafe.Sizeof(mailPublication{})) + int(unsafe.Sizeof(mailPublicationCaptures{}))

func (s *MailBufferStore) beginPublicationLocked(session *MailBufferSession) *mailPublication {
	if s.publicationOwner == nil {
		return nil
	}
	if !s.metadataFitsLocked(session, mailPublicationBytes) {
		return nil
	}
	s.chargeMetadataLocked(session, mailPublicationBytes)
	session.metadataReservations++
	session.publicationUnready++
	r := &mailPublication{session: session, previous: s.publicationTail, liveNext: session.publicationLive}
	session.publicationLive = r
	if s.publicationTail == nil {
		s.publicationHead = r
	} else {
		s.publicationTail.next = r
	}
	s.publicationTail = r
	return r
}
func (s *MailBufferStore) unlinkPublicationLocked(r *mailPublication) {
	if r.previous == nil {
		s.publicationHead = r.next
	} else {
		r.previous.next = r.next
	}
	if r.next == nil {
		s.publicationTail = r.previous
	} else {
		r.next.previous = r.previous
	}
	r.previous, r.next = nil, nil
}
func (s *MailBufferStore) releasePublicationLocked(r *mailPublication) {
	at := &r.session.publicationLive
	for *at != nil && *at != r {
		at = &(*at).liveNext
	}
	if *at == r {
		*at = r.liveNext
	}
	r.liveNext = nil
	s.releaseMetadataLocked(r.session, mailPublicationBytes)
	r.session.metadataReservations--
	if !r.ready {
		r.session.publicationUnready--
	}
}
func (s *MailBufferStore) removePublicationLocked(r *mailPublication) {
	s.unlinkPublicationLocked(r)
	s.releasePublicationLocked(r)
	s.publicationOwner.requestPublication()
}
func (s *MailBufferStore) publicationLossCountedLocked(session *MailBufferSession, packet gopacket.Packet) bool {
	for r := session.publicationLive; r != nil; r = r.liveNext {
		if r.packet == packet && packet != nil {
			return r.lossCounted
		}
	}
	return false
}
func (s *MailBufferStore) discardPublicationLocked(session *MailBufferSession, packet gopacket.Packet) {
	if s.publicationOwner == nil || packet == nil {
		return
	}
	for r := session.publicationLive; r != nil; r = r.liveNext {
		if r.packet == packet && !r.ready {
			s.removePublicationLocked(r)
			break
		}
	}
}
func (s *MailBufferStore) parkPublication(session *MailBufferSession, info capture.PacketInfo, metadata *data.PacketMetadata, selected MailSelectedContribution, guard func() bool, proof *MailMetadataReservation, release func()) bool {
	s.mu.Lock()
	for r := s.publicationHead; r != nil; r = r.next {
		if r.session == session && r.packet == info.Packet && !r.ready {
			r.session.publicationUnready--
			r.info, r.metadata, r.selected, r.guard, r.proof, r.release, r.ready = info, metadata, selected, guard, proof, release, true
			s.mu.Unlock()
			s.publicationOwner.requestPublication()
			return true
		}
	}
	s.mu.Unlock()
	return false
}
func (p *EmailPacketProcessor) requestPublication() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Only flags are protected by publicationMu. External policy, publication and
// lease callbacks always execute with both publicationMu and store.mu released.
func (p *EmailPacketProcessor) drainPublication() {
	p.publicationMu.Lock()
	if p.publicationRunning {
		p.publicationMu.Unlock()
		return
	}
	p.publicationRunning = true
	p.publicationDone = make(chan struct{})
	done := p.publicationDone
	p.publicationMu.Unlock()
	defer func() { p.publicationMu.Lock(); p.publicationRunning = false; close(done); p.publicationMu.Unlock() }()
	for {
		s := p.store
		s.mu.Lock()
		r := s.publicationHead
		if r == nil || !r.ready {
			s.mu.Unlock()
			return
		}
		closed := s.closed
		failed := r.session.failed && !r.independent
		s.unlinkPublicationLocked(r)
		// Unlinking linearizes admission; the active ticket and graph/raw lease
		// remain charged until the external callback and release finish.
		s.mu.Unlock()
		err := error(nil)
		if closed || failed || p.ctx != nil && p.ctx.Err() != nil {
			r.proof.Release()
		} else if r.selected.ForwardDetached != nil {
			err = r.selected.ForwardDetached(p.ctx, r.info, r.metadata, r.guard, r.proof.Release)
		} else if r.selected.ForwardRetained != nil {
			err = r.selected.ForwardRetained(r.info, r.metadata, r.guard, r.proof.Release)
		} else if r.selected.Forward != nil {
			err = r.selected.Forward(r.info, r.metadata, r.guard)
			r.proof.Release()
		}
		if err != nil {
			p.handler.forwardErrors.Add(1)
			logger.Error("Failed to forward ordered mail original", "error", err)
		}
		if r.independent {
			s.mu.Lock()
			r.published = true
			r.selected = MailSelectedContribution{}
			r.guard = nil
			r.proof = nil
			r.metadata = nil
			if r.rawRetired {
				s.releaseIndependentRawLocked(r)
				s.releasePublicationLocked(r)
				s.retireLocked(r.session)
			}
			s.mu.Unlock()
		} else {
			release := r.release
			s.mu.Lock()
			r.info = capture.PacketInfo{}
			r.packet = nil
			r.metadata = nil
			r.selected = MailSelectedContribution{}
			r.guard = nil
			r.proof = nil
			r.release = nil
			s.mu.Unlock()
			release()
			s.mu.Lock()
			s.releasePublicationLocked(r)
			s.retireLocked(r.session)
			s.mu.Unlock()
		}
	}
}
func (p *EmailPacketProcessor) joinPublication() {
	for {
		p.drainPublication()
		p.publicationMu.Lock()
		running, done := p.publicationRunning, p.publicationDone
		p.publicationMu.Unlock()
		if !running {
			return
		}
		<-done
	}
}

// A classified legacy-provider lease may contain several originals. Pending
// tickets share its existing charge until its final publication completes.
func (l *MailBufferLease) retainPublication() func() {
	l.publicationMu.Lock()
	l.publicationRefs++
	l.publicationMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.publicationMu.Lock()
			l.publicationRefs--
			release := l.publicationRefs == 0 && l.publicationRelease
			l.publicationMu.Unlock()
			if release {
				l.Release()
			}
		})
	}
}

// Projection text borrows the still-pinned owner/legacy content. Reserve the
// newly allocated protobuf descriptors and recipient pointer array separately.
func mailProjectionBytes(recipients int) int {
	base := int(unsafe.Sizeof(data.PacketMetadata{})) + int(unsafe.Sizeof(data.EmailMetadata{}))
	slot := int(unsafe.Sizeof(""))
	if recipients < 0 || recipients > (math.MaxInt-base)/slot {
		return -1
	}
	return base + recipients*slot
}
func (l *mailStoreGraphLease) reserveProjection(n int) bool {
	s := l.raw.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 0 || !l.graph.graph.charge(n) {
		return false
	}
	l.bytes += n
	return true
}
func (l *MailBufferLease) reserveProjection(n int) bool {
	s := l.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 0 || !s.metadataFitsLocked(l.session, n) {
		return false
	}
	s.chargeMetadataLocked(l.session, n)
	l.backingBytes += n
	return true
}

type mailDeferredRaw struct {
	count           int
	bytes, metadata uint64
	selection       int
	protected       int
}

func (a *mailDeferredRaw) add(b mailDeferredRaw) {
	a.count += b.count
	a.bytes += b.bytes
	a.metadata += b.metadata
	a.selection += b.selection
	a.protected += b.protected
}
func (s *MailBufferStore) independentPublicationLocked(session *MailBufferSession, packet gopacket.Packet) *mailPublication {
	if packet == nil {
		return nil
	}
	for r := session.publicationLive; r != nil; r = r.liveNext {
		if r.packet == packet && r.independent {
			return r
		}
	}
	return nil
}
func (s *MailBufferStore) independentlySelected(session *MailBufferSession, packet gopacket.Packet) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.independentPublicationLocked(session, packet) != nil
}

// Transfer one existing raw/snapshot charge to the publication ticket when its
// parser owner retires first. The allocation is counted once across both users.
func (s *MailBufferStore) deferIndependentRawLocked(session *MailBufferSession, info capture.PacketInfo, snapshot MailSelectionSnapshot, queued bool) mailDeferredRaw {
	r := s.independentPublicationLocked(session, info.Packet)
	if r == nil {
		return mailDeferredRaw{}
	}
	r.rawRetired = true
	if r.published {
		r.info = capture.PacketInfo{}
		r.packet = nil
		r.snapshot = nil
		s.releasePublicationLocked(r)
		return mailDeferredRaw{protected: 1}
	}
	n := 0
	if snapshot != nil {
		n = snapshot.Bytes()
	}
	r.rawBytes = mailOriginalBytes(info.Packet) + uint64(n)
	r.rawMetadata = mailOriginalMetadataBytes(info.Packet)
	r.rawSelection = n
	r.snapshot = snapshot
	if queued {
		s.stats.InFlightPackets++
		s.stats.InFlightBytes += r.rawBytes
		s.stats.InFlightSelectionBytes += uint64(n)
	}
	return mailDeferredRaw{count: 1, bytes: r.rawBytes, metadata: r.rawMetadata, selection: n, protected: 1}
}
func (s *MailBufferStore) releaseIndependentRawLocked(r *mailPublication) {
	session := r.session
	s.stats.TotalPackets--
	s.stats.RetainedBytes -= r.rawBytes
	s.stats.RetainedMetadataBytes -= r.rawMetadata
	s.stats.InFlightPackets--
	s.stats.InFlightBytes -= r.rawBytes
	s.stats.RetainedSelectionBytes -= uint64(r.rawSelection)
	s.stats.InFlightSelectionBytes -= uint64(r.rawSelection)
	session.heldPackets--
	session.heldBytes -= r.rawBytes
	session.selectionBytes -= r.rawSelection
	r.info = capture.PacketInfo{}
	r.packet = nil
	r.snapshot = nil
}

// Freeze whole-original IP/empty-policy proof before any new bytes are offered
// to native framing. Local content predicates remain mandatory and cannot use
// this branch. Raw and semantic users share the already charged original.
// It runs before Buffer exposes an admitted raw
// record to asynchronous parser callbacks. Its snapshot and original are still
// covered by the existing admission reservation throughout the policy calls.
func (p *EmailPacketProcessor) prepareIndependentPublication(session *MailBufferSession, info capture.PacketInfo, snapshot MailSelectionSnapshot, entry *mailPublication, originalOnly bool) error {
	h, s := p.handler, p.store
	h.filterMu.RLock()
	positive := h.contentFilter != nil && h.contentFilter.HasFilters()
	h.filterMu.RUnlock()
	if positive {
		return nil
	}
	if _, ok := h.selectionProvider.(MailGroupedSelectionBudgetProvider); !ok {
		return nil
	}
	local, ok := snapshot.(*mailLocalSelection)
	if !ok || local.lifetime == nil {
		return nil
	}
	token := local.lifetime
	budget, err := h.MailOriginalOwnersBudget(snapshot, nil)
	if err != nil {
		return err
	}
	proof := s.ReservePublicationMetadata(session, budget)
	if proof == nil {
		return fmt.Errorf("independent proof budget refused")
	}
	selected, err := h.SelectMailOriginalOwners(snapshot, nil, budget)
	if err != nil || selected.ForwardRetained == nil {
		proof.Release()
		return err
	}
	if selected.Bytes < 0 || selected.Bytes > budget || !proof.Shrink(budget-selected.Bytes) {
		proof.Release()
		return fmt.Errorf("invalid independent proof")
	}
	guard := func() bool {
		h.filterMu.RLock()
		defer h.filterMu.RUnlock()
		return h.filterLifetime == token && (h.contentFilter == nil || !h.contentFilter.HasFilters())
	}
	protocol := ""
	if !originalOnly && p.factory != nil {
		if p.factory.pop3 {
			protocol = "POP3"
		}
		if tcp, ok := info.Packet.TransportLayer().(*layers.TCP); ok && p.factory.protocolPorts != nil {
			protocol = p.factory.protocolPorts[uint16(tcp.DstPort)]
			if protocol == "" {
				protocol = p.factory.protocolPorts[uint16(tcp.SrcPort)]
			}
			protocol = strings.ToUpper(protocol)
		}
	}
	s.mu.Lock()
	entry.independent = true
	entry.snapshot, entry.selected, entry.guard, entry.proof = snapshot, selected, guard, proof
	if protocol != "" {
		entry.metadata = &data.PacketMetadata{Protocol: protocol}
	}
	s.mu.Unlock()
	return nil
}
