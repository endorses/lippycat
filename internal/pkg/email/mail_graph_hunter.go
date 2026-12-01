//go:build hunter || tap || all

package email

import (
	"fmt"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"math"
	"unsafe"
)

// syncOriginalGraph publishes native facts only. It never matches policy or
// forwards from the assembler callback, and precedes reader handoff.
func (g *hunterMailGeneration) syncOriginalGraph() error {
	view := g.smtp.snapshotAvailableOwnership()
	if view == nil {
		return fmt.Errorf("native SMTP ownership unavailable")
	}
	defer view.Release()
	g.mu.Lock()
	starts, known := g.firstSeq, g.firstKnown
	g.mu.Unlock()
	var mappingErr error
	mapping := func(info capture.PacketInfo) (int, int64, int64, bool) {
		tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
		if !ok || info.Packet.NetworkLayer() == nil {
			return 0, 0, 0, false
		}
		dir := 0
		if info.Packet.NetworkLayer().NetworkFlow() != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		if !known[dir] {
			return 0, 0, 0, false
		}
		role := dir
		if g.smtp.clientDir == reassembly.TCPDirServerToClient {
			role = 1 - dir
		}
		seq := tcp.Seq
		if tcp.SYN {
			seq++
		}
		delta := int64(int32(seq - (starts[dir] + uint32(view.ends[role]))))
		if delta > 0 && view.ends[role] > math.MaxInt64-delta {
			mappingErr = fmt.Errorf("SMTP original offset exhausted")
			return role, 0, 0, false
		}
		begin := view.ends[role] + delta
		if begin < 0 {
			mappingErr = fmt.Errorf("SMTP original precedes native sequence origin")
			return role, 0, 0, false
		}
		if int64(len(tcp.Payload)) > math.MaxInt64-begin {
			mappingErr = fmt.Errorf("SMTP original span exhausted")
			return role, 0, 0, false
		}
		return role, begin, begin + int64(len(tcp.Payload)), true
	}
	if err := g.processor.store.syncGraphOwnership(g.session, mapping, view, true); err != nil {
		return err
	}
	if mappingErr != nil {
		return mappingErr
	}
	if view.closureKnown {
		if err := g.processor.store.closeGraphOwnersThrough(g.session, view.closedThrough); err != nil {
			return err
		}
	}
	// The graph now owns classifications for every captured original. Only the
	// unclassified partial line stays in native framing; no payload history is kept.
	through := view.retired
	for dir := range 2 {
		for _, v := range view.ranges[dir] {
			through[dir] = max(through[dir], v.end)
		}
	}
	g.smtp.retireOwnership(through)
	return nil
}

func (g *hunterMailGeneration) graphFailure(err error) {
	logger.Debug("Refused SMTP original ownership", "error", err)
	g.processor.store.Abort(g.session, "ownership_invalid")
}

// resolveGraphBefore abandons only parser-ordered older owners. Native capture
// may already contain future commands; their offsets cannot be swept by reset.
func (g *hunterMailGeneration) resolveGraphBefore(end int64, all bool) error {
	s := g.processor.store
	s.mu.Lock()
	defer s.mu.Unlock()
	graph := g.session.graph
	if graph == nil || graph.closed || g.session.failed {
		return nil
	}
	for owner := graph.owners; owner != nil; {
		next := owner.next
		if !owner.resolved && (all || owner.id < end) {
			if err := graph.resolveOwner(owner.id, nil, mailOwnerUnavailable); err != nil {
				return err
			}
		}
		owner = next
	}
	return nil
}

func (g *hunterMailGeneration) handleGraphComplete(m *types.EmailMetadata, owner int64, mark smtpCompletionMark) {
	if err := g.syncOriginalGraph(); err != nil {
		g.graphFailure(err)
		return
	}
	h := g.processor.handler
	h.filterMu.RLock()
	verdict := mailOwnerAccepted
	if h.contentFilter != nil && h.contentFilter.HasFilters() && !h.contentFilter.Match(m) {
		verdict = mailOwnerRejected
	}
	h.filterMu.RUnlock()
	if err := g.processor.store.resolveGraphOwner(g.session, owner, m, verdict); err != nil {
		g.graphFailure(err)
		return
	}
	if verdict == mailOwnerAccepted {
		if mark.scope.Available() {
			g.observeSMTPCompletion(owner, mark)
		} else if reporter, ok := h.selectionProvider.(EmailLossReporter); ok && mark.refused {
			reporter.RecordEmailLoss("smtp_completion_mark", 0)
		}
	}
	g.drainOriginalGraph()
}

func (g *hunterMailGeneration) drainOriginalGraph() {
	h := g.processor.handler
	h.filterMu.RLock()
	independent := h.contentFilter == nil || !h.contentFilter.HasFilters()
	h.filterMu.RUnlock()
	for {
		lease, err := g.processor.store.acquireGraphReady(g.session, independent)
		if err != nil {
			g.graphFailure(err)
			return
		}
		if lease == nil {
			if independent && g.forwardIndependentGraphHead() {
				continue
			}
			return
		}
		if !h.forwardGraphOriginal(g.session, lease, g.protocol) {
			lease.Release()
		}
	}
}

func (h *EmailHunterHandler) forwardGraphOriginal(session *MailBufferSession, lease *mailStoreGraphLease, protocol string) (parked bool) {
	info, snapshot, _ := lease.graph.packet()
	if h.store.independentlySelected(session, info.Packet) {
		return false
	}
	packet, ok := snapshot.(*mailLocalSelection)
	if !ok || packet.lifetime == nil {
		lease.raw.Discard(0)
		return
	}
	token := packet.lifetime
	localCurrent := func() bool {
		h.filterMu.RLock()
		defer h.filterMu.RUnlock()
		return h.filterLifetime == token
	}
	h.filterMu.RLock()
	positive := h.contentFilter != nil && h.contentFilter.HasFilters()
	h.filterMu.RUnlock()
	if !localCurrent() || lease.graph.verdict == mailOwnerRejected || (lease.graph.verdict == mailOwnerUnavailable && positive) {
		lease.raw.Discard(0)
		return
	}
	owners := lease.graph.owners
	if !lease.graph.transactionOnly || lease.graph.verdict != mailOwnerAccepted {
		if positive {
			lease.raw.Discard(0)
			return
		}
		owners = nil // unavailable/control bytes require independent packet authority
	}
	// POP3/IMAP retain their integrity guard through final producer sealing.
	// SMTP admission is checked by the shared driver before external custody;
	// ordinary owner Close must not revoke an already accepted SMTP product.
	if len(owners) > 0 && (protocol == "POP3" || protocol == "IMAP") {
		capturedCurrent := localCurrent
		localCurrent = func() bool {
			if !capturedCurrent() {
				return false
			}
			h.store.mu.Lock()
			defer h.store.mu.Unlock()
			return !session.failed
		}
	}
	for _, owner := range owners {
		local, valid := owner.Common.(*mailLocalSelection)
		if !valid || local.lifetime != token {
			lease.raw.Discard(0)
			return
		}
	}
	budget, err := h.MailOriginalOwnersBudget(snapshot, owners)
	if err != nil {
		h.store.abortGraphPublication(lease, "selection_invalid")
		return
	}
	reservation := h.store.ReservePublicationMetadata(session, budget)
	if reservation == nil {
		h.store.abortGraphPublication(lease, "selection_limit")
		return
	}
	selected, err := h.SelectMailOriginalOwners(snapshot, owners, budget)
	if err != nil {
		reservation.Release()
		h.store.abortGraphPublication(lease, "selection_invalid")
		return
	}
	if selected.Forward == nil {
		reservation.Release()
		lease.raw.Discard(0)
		return
	}
	if selected.ForwardRetained == nil || selected.Bytes < 0 || selected.Bytes > budget || !reservation.Shrink(budget-selected.Bytes) {
		reservation.Release()
		h.store.abortGraphPublication(lease, "selection_invalid")
		return
	}
	var metadata *data.PacketMetadata
	if len(owners) == 1 {
		m := owners[0].Metadata
		if !lease.reserveProjection(mailProjectionBytes(len(m.RcptTo))) {
			reservation.Release()
			h.store.abortGraphPublication(lease, "metadata_limit")
			return false
		}
		metadata = &data.PacketMetadata{Email: &data.EmailMetadata{MailFrom: m.MailFrom, RcptTo: append([]string(nil), m.RcptTo...), Subject: m.Subject, MessageId: m.MessageID, ContentType: m.ContentType, BodyPreview: m.BodyPreview, BodySize: int32(m.BodySize), BodyTruncated: m.BodyTruncated}}
	}
	if protocol == "" {
		protocol = h.protocol
	}
	if protocol != "" {
		if metadata == nil {
			if !lease.reserveProjection(int(unsafe.Sizeof(data.PacketMetadata{}))) {
				reservation.Release()
				h.store.abortGraphPublication(lease, "metadata_limit")
				return false
			}
			metadata = &data.PacketMetadata{}
		}
		metadata.Protocol = protocol
	}
	if h.store.parkPublication(session, info, metadata, selected, localCurrent, reservation, lease.Release) {
		return true
	}
	if h.store.publicationOwner != nil {
		reservation.Release()
		lease.raw.Discard(0)
		return false
	}
	if err := selected.ForwardRetained(info, metadata, localCurrent, reservation.Release); err != nil {
		h.forwardErrors.Add(1)
		logger.Error("Failed to forward SMTP original", "error", err)
	}
	return false
}

// finishOriginalGraph runs while the final parser worker still pins the store.
// Incomplete content is unavailable, never a completed match. Explicitly unknown
// final bytes can still use independent packet evidence without local positives.
func (g *hunterMailGeneration) finishOriginalGraph(publish bool) {
	if publish {
		if err := g.syncOriginalGraph(); err != nil {
			g.graphFailure(err)
		} else {
			s := g.processor.store
			s.mu.Lock()
			graph := g.session.graph
			var failure error
			if graph != nil && !graph.closed {
				for r := graph.head; r != nil; r = r.next {
					if r.covered < r.end {
						failure = graph.assignRange(mailOriginalRef{graph, r, r.id}, smtpOwnedRange{begin: r.covered, end: r.end, kind: smtpOwnershipUnavailable})
						if failure != nil {
							break
						}
					}
				}
			}
			s.mu.Unlock()
			if failure != nil {
				g.graphFailure(failure)
			} else if err := g.resolveGraphBefore(0, true); err != nil {
				g.graphFailure(err)
			} else {
				g.drainOriginalGraph()
			}
		}
	}
	g.processor.store.closeGraph(g.session)
}

// Independent captured packet authority needs no pending message facts when no
// mandatory local content selector applies. Owner common evidence remains in
// the graph after the original is released; it can still constrain later bytes.
func (g *hunterMailGeneration) forwardIndependentGraphHead() bool {
	h, s := g.processor.handler, g.processor.store
	s.mu.Lock()
	graph := g.session.graph
	already := graph != nil && graph.head != nil && s.independentPublicationLocked(g.session, graph.head.info.Packet) != nil
	s.mu.Unlock()
	if already {
		lease, err := s.acquireGraphReady(g.session, true, true)
		if err != nil {
			g.graphFailure(err)
			return false
		}
		if lease == nil {
			return false
		}
		lease.Release()
		return true
	}
	copy, copyErr := s.copyGraphIndependentSnapshot(g.session)
	if copyErr != nil {
		g.graphFailure(copyErr)
		return false
	}
	if copy == nil {
		return false
	}
	defer copy.Release()
	snapshot := copy.snapshot
	packet, ok := snapshot.(*mailLocalSelection)
	if !ok || packet.lifetime == nil {
		return false
	}
	token := packet.lifetime
	guard := func() bool {
		h.filterMu.RLock()
		defer h.filterMu.RUnlock()
		return h.filterLifetime == token && (h.contentFilter == nil || !h.contentFilter.HasFilters())
	}
	if !guard() {
		return false
	}
	budget, err := h.MailOriginalOwnersBudget(snapshot, nil)
	if err != nil {
		return false
	}
	reservation := s.ReservePublicationMetadata(g.session, budget)
	if reservation == nil {
		g.graphFailure(fmt.Errorf("independent proof budget refused"))
		return false
	}
	selected, err := h.SelectMailOriginalOwners(snapshot, nil, budget)
	if err != nil || selected.Forward == nil {
		reservation.Release()
		return false
	}
	if selected.ForwardRetained == nil || selected.Bytes < 0 || selected.Bytes > budget || !reservation.Shrink(budget-selected.Bytes) {
		reservation.Release()
		g.graphFailure(fmt.Errorf("invalid independent proof"))
		return false
	}
	lease, err := s.acquireGraphReady(g.session, true, true)
	if err != nil || lease == nil {
		reservation.Release()
		if err != nil {
			g.graphFailure(err)
		}
		return false
	}
	info, _, _ := lease.graph.packet()
	var metadata *data.PacketMetadata
	if g.protocol != "" {
		if !lease.reserveProjection(int(unsafe.Sizeof(data.PacketMetadata{}))) {
			reservation.Release()
			s.abortGraphPublication(lease, "metadata_limit")
			lease.Release()
			return false
		}
		metadata = &data.PacketMetadata{Protocol: g.protocol}
	}
	if s.parkPublication(g.session, info, metadata, selected, guard, reservation, lease.Release) {
		return true
	}
	if s.publicationOwner != nil {
		reservation.Release()
		lease.raw.Discard(0)
		lease.Release()
		return false
	}
	if err := selected.ForwardRetained(info, metadata, guard, reservation.Release); err != nil {
		h.forwardErrors.Add(1)
		logger.Error("Failed to forward independent SMTP original", "error", err)
	}
	lease.Release()
	return true
}
