//go:build hunter || tap || all

package http

import "context"

// removePublication runs under store.mu. Originals, rather than a second ready
// queue, own the global frontier and its existing byte/packet reservations.
func (s *HunterBufferStore) removePublication(r *hunterOriginal) {
	if !r.orderQueued {
		return
	}
	if r.orderPrev == nil {
		s.orderHead = r.orderNext
	} else {
		r.orderPrev.orderNext = r.orderNext
	}
	if r.orderNext == nil {
		s.orderTail = r.orderPrev
	} else {
		r.orderNext.orderPrev = r.orderPrev
	}
	r.orderPrev, r.orderNext, r.orderQueued = nil, nil, false
	r.session.publicationQueued--
}

// drainPublication serializes actual publisher admissions across connections.
// Reentrant release/error callbacks request another pass instead of recursing
// into a publisher or taking a lock already held by its caller.
func (p *HTTPPacketProcessor) drainPublication() {
	p.publicationMu.Lock()
	p.publicationRequested = true
	if p.finitePublication.Load() || p.publicationRunning {
		p.publicationMu.Unlock()
		return
	}
	p.runPublicationLocked(p.ctx)
}

// SetFinitePublication is configured before capture input. Native callbacks
// then only mark the frontier ready, since the forwarding pool can block.
func (p *HTTPPacketProcessor) SetFinitePublication(enabled bool) {
	p.finitePublication.Store(enabled)
}

// DrainFinitePublication is called by the ordered file owner outside native
// parser and capture-policy locks. The context identifies the in-flight raw
// holder, when present, and remains the lifetime for forwarding admission.
func (p *HTTPPacketProcessor) DrainFinitePublication(ctx context.Context) {
	if !p.finitePublication.Load() {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	if p.ctx.Err() != nil {
		cancel()
	}
	p.joinPublication(ctx)
}

func (p *HTTPPacketProcessor) joinPublication(ctx context.Context) {
	p.publicationMu.Lock()
	if p.publicationRunning {
		p.publicationRequested = true
		if p.publicationDone == nil {
			p.publicationDone = make(chan struct{})
		}
		done := p.publicationDone
		p.publicationMu.Unlock()
		<-done
		return
	}
	p.runPublicationLocked(ctx)
}

func (p *HTTPPacketProcessor) runPublicationLocked(ctx context.Context) {
	p.publicationRunning = true
	for {
		p.publicationRequested = false
		p.publicationMu.Unlock()
		p.drainPublicationFrontier(ctx)
		p.publicationMu.Lock()
		if !p.publicationRequested {
			p.publicationRunning = false
			if p.publicationDone != nil {
				close(p.publicationDone)
				p.publicationDone = nil
			}
			p.publicationMu.Unlock()
			return
		}
	}
}

func (p *HTTPPacketProcessor) drainPublicationFrontier(ctx context.Context) {
	for {
		p.store.mu.Lock()
		r := p.store.orderHead
		if r == nil {
			p.store.mu.Unlock()
			return
		}
		g := r.session.publicationOwner
		lease := r.pendingLease
		r.session.publicationActive++
		p.store.mu.Unlock()
		if g == nil {
			panic("HTTP publication frontier has no owner")
		}
		var err error
		if lease == nil && !g.positive() {
			lease, err = p.store.AcquireIndependent(g.session)
		}
		if err == nil && lease == nil {
			lease, err = p.store.AcquireReady(g.session)
		}
		if err != nil {
			g.fail("selection")
		} else if lease != nil {
			p.store.mu.Lock()
			original := lease.original
			p.store.removePublication(original)
			original.pendingLease = nil
			p.store.mu.Unlock()
			g.forwardLease(ctx, lease)
		}
		p.store.mu.Lock()
		g.session.publicationActive--
		p.store.mu.Unlock()
		p.retirePublication(g)
		p.store.mu.Lock()
		unchanged := p.store.orderHead == r
		p.store.mu.Unlock()
		if unchanged {
			return // The oldest original still needs completed HTTP authority.
		}
	}
}

func (p *HTTPPacketProcessor) endPublication(g *hunterHTTPConnection) {
	p.store.mu.Lock()
	g.session.publicationEnded = true
	p.store.mu.Unlock()
	p.retirePublication(g)
	p.drainPublication()
}

// A completed worker can still own queued originals behind an earlier flow.
// Keep its charged immutable routing/framing owner until that queue empties.
func (p *HTTPPacketProcessor) retirePublication(g *hunterHTTPConnection) {
	p.store.mu.Lock()
	done := g.session.publicationEnded && g.session.publicationQueued == 0 && g.session.publicationActive == 0 && g.session.publicationOwner == g
	if done {
		g.session.publicationOwner = nil
	}
	p.store.mu.Unlock()
	if done {
		g.quota.Release()
	}
}
