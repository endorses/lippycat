//go:build hunter || tap || all

package email

import (
	"math"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

func (g *hunterMailGeneration) observeSMTPCompletion(id int64, mark smtpCompletionMark) {
	h := g.processor.handler
	observer, ok := h.selectionProvider.(SMTPCompletionObserver)
	if !ok || !observer.ObservesSMTPCompletions() {
		return
	}
	completion := SMTPCompletion{Scope: mark.scope, CheckedEncapsulation: g.session.Key().CheckedEncapsulationScope,
		Network: g.network, Transport: g.transport, CaptureTime: mark.at, Replay: mark.replay}
	if g.smtp.clientDir == reassembly.TCPDirServerToClient {
		completion.Network = completion.Network.Reverse()
		completion.Transport = completion.Transport.Reverse()
	}
	g.processor.store.withSMTPCompletionAuthority(g.session, id, func(owner *mailGraphOwner) {
		common, ok := owner.common.(*mailLocalSelection)
		if !ok || common.lifetime == nil || common.remote == nil {
			return
		}
		h.filterMu.RLock()
		defer h.filterMu.RUnlock()
		if h.filterLifetime != common.lifetime || h.contentFilter == nil || !h.contentFilter.HasFilters() ||
			!h.contentFilter.Match(owner.metadata) || g.processor.ctx.Err() != nil {
			return
		}
		completion.Metadata = owner.metadata
		observer.ObserveSMTPCompletion(common.remote, completion)
	})
}

// Pin the already charged immutable proof and metadata through synchronous
// admission. Original leases and parser failure retain their normal cleanup.
func (s *MailBufferStore) withSMTPCompletionAuthority(session *MailBufferSession, id int64, observe func(*mailGraphOwner)) {
	s.mu.Lock()
	graph := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || graph == nil || graph.closed || graph.leases == math.MaxInt {
		s.mu.Unlock()
		return
	}
	owner := graph.owner(id)
	if owner == nil || !owner.resolved || owner.verdict != mailOwnerAccepted || owner.metadata == nil || owner.refs == math.MaxInt {
		s.mu.Unlock()
		return
	}
	owner.refs++
	graph.leases++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		owner.refs--
		graph.leases--
		graph.retireOwners()
		graph.finishClose()
		s.retireLocked(session)
	}()
	observe(owner)
}
