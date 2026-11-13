//go:build hunter || tap || all

package http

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
	if p.publicationRunning {
		p.publicationMu.Unlock()
		return
	}
	p.publicationRunning = true
	for {
		p.publicationRequested = false
		p.publicationMu.Unlock()
		p.drainPublicationFrontier()
		p.publicationMu.Lock()
		if !p.publicationRequested {
			p.publicationRunning = false
			p.publicationMu.Unlock()
			return
		}
	}
}

func (p *HTTPPacketProcessor) drainPublicationFrontier() {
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
			g.forwardLease(lease)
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
