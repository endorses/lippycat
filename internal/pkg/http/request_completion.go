//go:build hunter || tap || all

package http

import (
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// RequestCompletionObserver may use the immutable captured policy common to
// the request's contributors. It cannot grant permission to publish originals.
type RequestCompletionObserver interface {
	ObservesHTTPRequestCompletions() bool
	ObserveHTTPRequestCompletion(HTTPSelectionSnapshot, RequestCompletion)
}

type requestCompletionMark struct {
	end       int64
	timestamp time.Time
	scope     observationscope.Scope
	known     bool
	flags     controlFlags
	next      *requestCompletionMark
}

const requestCompletionMarkBytes = int(unsafe.Sizeof(requestCompletionMark{}))

func (g *hunterHTTPConnection) recordRequestCompletionMarks(index int, sg reassembly.ScatterGather) {
	if g.requestObserver == nil || g.requestMarksFailed[index] {
		return
	}
	reassembly.ForEachCaptureInfo(sg, func(end int, ci gopacket.CaptureInfo) {
		if g.requestMarksFailed[index] {
			return
		}
		var physicalScope observationscope.Scope
		timestamp, known := ci.Timestamp, !ci.Timestamp.IsZero()
		for _, item := range ci.AncillaryData {
			if physical, ok := item.(*hunterHTTPContext); ok {
				timestamp, known = physical.httpPhysicalCaptureTime()
				physicalScope = physical.physicalScope
				break
			}
		}
		if !g.quota.Grow(requestCompletionMarkBytes + physicalScope.RetainedTextBytes()) {
			g.requestMarksFailed[index] = true
			g.releaseRequestCompletionMarks(index, g.delivered[index]+int64(end))
			g.processor.recordLoss("request_completion_mark", 0)
			return
		}
		mark := &requestCompletionMark{end: g.delivered[index] + int64(end), timestamp: timestamp,
			scope: physicalScope, known: known, flags: controlAncillaryFlags(ci.AncillaryData)}
		if tail := g.requestMarksTail[index]; tail != nil {
			tail.next = mark
		} else {
			g.requestMarks[index] = mark
		}
		g.requestMarksTail[index] = mark
	})
}

func (g *hunterHTTPConnection) releaseRequestCompletionMarks(index int, through int64) {
	for mark := g.requestMarks[index]; mark != nil && mark.end <= through; mark = g.requestMarks[index] {
		g.requestMarks[index] = mark.next
		g.quota.Shrink(requestCompletionMarkBytes + mark.scope.RetainedTextBytes())
	}
	if g.requestMarks[index] == nil {
		g.requestMarksTail[index] = nil
	}
}

func (g *hunterHTTPConnection) observeHTTPRequest(id HTTPOwnerID, end int64, metadata *types.HTTPMetadata) {
	if g.requestObserver == nil || metadata.IsServer {
		return
	}
	g.mu.Lock()
	mark := g.requestMarks[id.Direction]
	var partial, filtered bool
	for mark != nil {
		if mark.end > id.HeaderBegin {
			// Raw analysis retains the compatibility path for a request with
			// unavailable original time. Do not publish a second copy here.
			if !mark.known {
				mark = nil
				break
			}
			partial = partial || mark.flags.partial
			filtered = filtered || mark.flags.filtered
			if mark.end >= end {
				break
			}
		}
		mark = mark.next
	}
	var completion RequestCompletion
	if mark != nil && mark.scope.Available() {
		key := g.session.Key()
		completion = RequestCompletion{Scope: mark.scope, CheckedEncapsulation: key.Prefix, Network: g.netFlow, Transport: g.transportFlow,
			CaptureTime: mark.timestamp, Replay: g.replay, Partial: partial, Filtered: filtered, Metadata: metadata}
		if id.Direction != 0 {
			completion.Network = completion.Network.Reverse()
			completion.Transport = completion.Transport.Reverse()
		}
	}
	g.mu.Unlock()
	if completion.Metadata == nil {
		return
	}
	g.processor.store.withRequestAuthority(g.session, id, func(snapshot HTTPSelectionSnapshot) {
		p := g.processor
		p.filterMu.RLock()
		defer p.filterMu.RUnlock()
		if !g.failed.Load() && p.localGeneration == g.localGeneration && p.ctx.Err() == nil {
			g.requestObserver.ObserveHTTPRequestCompletion(snapshot, completion)
		}
	})
}

func (s *HunterBufferStore) withRequestAuthority(session *HunterBufferSession, id HTTPOwnerID, observe func(HTTPSelectionSnapshot)) {
	s.mu.Lock()
	if !s.valid(session) || session.failed {
		s.mu.Unlock()
		return
	}
	o := s.owner(session, id)
	if o == nil || o.resolved || o.closed || o.common == nil {
		s.mu.Unlock()
		return
	}
	common := o.common
	s.snapshotRef(common)
	session.jobs++
	s.mu.Unlock()

	observe(common.value)

	s.mu.Lock()
	session.jobs--
	s.snapshotRelease(session, common)
	s.retire(session)
	s.mu.Unlock()
}
