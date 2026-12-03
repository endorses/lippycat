//go:build hunter || tap || all

package http

import (
	"fmt"
	"math"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

func (f *hunterHTTPFactory) PageRetention() reassembly.PageRetention { return f.processor }
func (p *HTTPPacketProcessor) ReservePages(count int, ac reassembly.AssemblerContext) bool {
	size := reassembly.PageRetentionBytes(count)
	if count < 0 || size < 0 {
		return false
	}
	per := uint64(0)
	if c, ok := ac.(*hunterHTTPContext); ok {
		per = uint64(unsafe.Sizeof(hunterHTTPContext{})) + uint64(len(c.namespace)+c.key.Scope.RetainedTextBytes()+c.key.Prefix.RetainedTextBytes()+c.physicalScope.RetainedTextBytes())
	}
	if count > 0 && per > (math.MaxUint64-uint64(size))/uint64(count) {
		return false
	}
	return p.store.reserveGlobal(uint64(size) + uint64(count)*per)
}
func (p *HTTPPacketProcessor) ReleasePages(count int, ac reassembly.AssemblerContext) {
	size := reassembly.PageRetentionBytes(count)
	if count < 0 || size < 0 {
		panic("invalid HTTP native page release")
	}
	per := uint64(0)
	if c, ok := ac.(*hunterHTTPContext); ok {
		per = uint64(unsafe.Sizeof(hunterHTTPContext{})) + uint64(len(c.namespace)+c.key.Scope.RetainedTextBytes()+c.key.Prefix.RetainedTextBytes()+c.physicalScope.RetainedTextBytes())
	}
	p.store.releaseGlobal(uint64(size) + uint64(count)*per)
}

// RecordFinalReplayObservation stores reader progress until ordered ingress has
// joined. FinishCapture applies it before native EOF can expose queued tails.
func (p *HTTPPacketProcessor) RecordFinalReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return fmt.Errorf("HTTP capture is closed")
	}
	if !p.finalKnown || at.After(p.final) {
		p.final, p.finalKnown = at, true
	}
	return nil
}

func (p *HTTPPacketProcessor) forwardIndependentOriginal(info capture.PacketInfo) {
	p.filterMu.RLock()
	generation := p.localGeneration
	p.filterMu.RUnlock()
	session := p.store.Open(HunterSessionKey{Flow: "original-local"})
	if session == nil {
		p.recordLoss("session_limit", 1)
		return
	}
	quota, err := p.store.ReserveMetadata(session, int(unsafe.Sizeof(hunterHTTPConnection{})))
	if err != nil {
		p.store.End(session)
		p.recordLoss("metadata_limit", 1)
		return
	}
	g := &hunterHTTPConnection{processor: p, session: session, localGeneration: generation, quota: quota}
	p.store.mu.Lock()
	session.publicationOwner, session.independentOnly = g, true
	p.store.mu.Unlock()
	defer g.EndHTTPStream()
	if _, err := p.store.Buffer(session, info); err != nil {
		p.recordLoss("original_limit", 1)
		return
	}
	p.drainPublication()
}
