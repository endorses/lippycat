package processor

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
)

type scopedSource struct {
	config   mediaadmission.Config
	children map[mediaadmission.DomainID]*SourceAdapter
	grace    time.Duration
	closed   atomic.Bool
}

// NewScopedSourceAdapter isolates authoritative local calls and endpoint lookup
// by observation domain. Visible SIP Call-IDs are preserved. Central output's
// legacy Call-ID grouping is not authority to clean up any individual domain.
func NewScopedSourceAdapter(config mediaadmission.Config, children map[mediaadmission.DomainID]*SourceAdapter, grace time.Duration) (*SourceAdapter, error) {
	if grace < 0 {
		return nil, fmt.Errorf("negative scoped call completion grace")
	}
	state := &scopedSource{config: config, children: make(map[mediaadmission.DomainID]*SourceAdapter), grace: grace}
	var clock *observationclock.Clock
	for _, domain := range config.Domains() {
		child := children[domain]
		if child == nil || child.proc == nil || child.scoped != nil {
			return nil, fmt.Errorf("missing local VoIP processor for domain %d", domain)
		}
		if clock == nil {
			clock = child.proc.config.ObservationClock
		} else if clock.Replay() != child.proc.config.ObservationClock.Replay() || clock.Replay() && clock != child.proc.config.ObservationClock {
			return nil, fmt.Errorf("scoped replay processors require one shared observation clock")
		}
		if child.proc.correlationIsolationEnabled() {
			for _, call := range child.ActiveCalls() {
				if call.CorrelationKey != "" {
					return nil, fmt.Errorf("native file domain must be bound before call admission")
				}
			}
		}
		state.children[domain] = child
	}
	for domain, child := range state.children {
		domain, child := domain, child
		child.proc.fileCorrelationDomain = uint32(domain)
		child.proc.fileCorrelationDomainKnown = true
		child.proc.config.CompletionGrace = grace
		child.SetCompletionHandler(func(call callregistry.Call, reason callregistry.EndReason) {
			state.complete(child, call, reason)
		})
	}
	return &SourceAdapter{scoped: state}, nil
}
func (s *scopedSource) child(iface string) *SourceAdapter {
	return s.children[s.config.DomainForInterface(iface)]
}
func (s *scopedSource) complete(child *SourceAdapter, call callregistry.Call, reason callregistry.EndReason) {
	active, ok := child.proc.CallScope(call.CallID, call.CorrelationKey)
	if !ok {
		return
	}
	if call.Lifetime.Session != 0 && call.Lifetime != active.Lifetime {
		return
	}
	lifetime := active.Lifetime
	if reason == callregistry.EndEvicted || reason == callregistry.EndShutdown {
		child.proc.FinalizeCallScopeLifetime(call.CallID, call.CorrelationKey, lifetime)
		return
	}
	// Notification runs before the existing call completion timer and outside
	// coordinator locks, so observers can safely cancel intermediate cleanup.
	if !child.proc.registry.NotifyCallCompleting(child.proc.callKey(call.CallID, call.CorrelationKey), lifetime) {
		return
	}
	if s.closed.Load() {
		return
	}
	child.proc.scheduleScopedCompletion(child.proc.callKey(call.CallID, call.CorrelationKey), lifetime, reason, s.grace)
}
func (s *scopedSource) close() {
	if s.closed.Swap(true) {
		return
	}
	for _, child := range s.children {
		child.Close()
	}
}
func scopedCacheKey(domain mediaadmission.DomainID, call callregistry.Call) string {
	return fmt.Sprintf("%d/%d/%d/%s", domain, call.Lifetime.Session, call.Lifetime.Generation, call.CallID)
}

// FilterCacheKey includes the authoritative lifetime for isolated adapters.
// Unknown calls cannot inherit or create cached identity attribution.
func (a *SourceAdapter) FilterCacheKey(callID, iface string) string {
	if a.scoped == nil {
		return callID
	}
	child := a.scoped.child(iface)
	if child == nil {
		return ""
	}
	call, ok := child.proc.Call(callID)
	if !ok {
		return ""
	}
	return a.FilterCacheKeyForLifetime(callID, iface, call.Lifetime)
}

// FilterCacheKeyForLifetime prevents delayed packets from inheriting a reused dialog's identities.
func (a *SourceAdapter) FilterCacheKeyForLifetime(callID, iface string, lifetime callregistry.Lifetime) string {
	if callID == "" {
		return ""
	}
	if child := a.correlationChild(iface); child != nil && child.proc != nil && child.proc.correlationIsolationEnabled() {
		return a.FilterCacheKeyForScopeLifetime(callID, iface, "", lifetime)
	}
	if a.scoped == nil {
		return callID
	}
	domain := a.scoped.config.DomainForInterface(iface)
	child := a.scoped.children[domain]
	if child == nil {
		return ""
	}
	call, ok := child.proc.Call(callID)
	if !ok || call.Lifetime != lifetime {
		return ""
	}
	return scopedCacheKey(domain, call)
}

type selectionObserver struct {
	domain   mediaadmission.DomainID
	observer callregistry.LifecycleObserver
}

func (o selectionObserver) OnCallStarted(call callregistry.Call) {
	call.CallID = scopedCacheKey(o.domain, call)
	o.observer.OnCallStarted(call)
}
func (o selectionObserver) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	call.CallID = scopedCacheKey(o.domain, call)
	o.observer.OnCallEnded(call, reason)
}

// AddSelectionLifecycleObserver is separate from output lifecycle callbacks:
// cache keys carry scope/lifetime, while visible output Call-ID remains original.
func (a *SourceAdapter) AddSelectionLifecycleObserver(observer callregistry.LifecycleObserver) {
	if a == nil {
		return
	}
	if a.scoped == nil {
		if a.proc != nil && a.proc.correlationIsolationEnabled() {
			a.AddLifecycleObserver(selectionObserver{0, observer})
		} else {
			a.AddLifecycleObserver(observer)
		}
		return
	}
	for domain, child := range a.scoped.children {
		child.AddLifecycleObserver(selectionObserver{domain, observer})
	}
}
func (a *SourceAdapter) SetMediaObserver(observer interface {
	RecordAttributedMedia(string, callregistry.Lifetime)
}) {
	a.mediaObserver = observer
}
func (a *SourceAdapter) RecordAttributedMedia(callID, iface string, lifetime callregistry.Lifetime) {
	if a == nil {
		return
	}
	if a.scoped != nil {
		if child := a.scoped.child(iface); child != nil {
			child.RecordAttributedMedia(callID, iface, lifetime)
		}
		return
	}
	if a.mediaObserver != nil {
		a.mediaObserver.RecordAttributedMedia(callID, lifetime)
	}
}

// RecordAttributedPacket carries transient full-frame evidence only after the
// source has resolved media to an exact current selected call lifetime.
func (a *SourceAdapter) RecordAttributedPacket(callID, iface string, lifetime callregistry.Lifetime, frame []byte) {
	if a == nil {
		return
	}
	if a.scoped != nil {
		if child := a.scoped.child(iface); child != nil {
			child.RecordAttributedPacket(callID, iface, lifetime, frame)
		}
		return
	}
	if observer, ok := a.mediaObserver.(interface {
		RecordAttributedPacket(string, callregistry.Lifetime, []byte)
	}); ok {
		observer.RecordAttributedPacket(callID, lifetime, frame)
	}
}

// AdvanceObservation expires every child and its capture-driven trailing-media
// grace deadlines. Callers first drain earlier native callbacks across domains.
func (a *SourceAdapter) AdvanceObservation(at time.Time) {
	if a == nil {
		return
	}
	if a.scoped == nil {
		if a.proc != nil {
			a.proc.AdvanceObservation(at)
		}
		return
	}
	s := a.scoped
	for _, child := range s.children {
		child.AdvanceObservation(at)
	}
}

// Completion belongs to this exact call incarnation. A real timer only wakes a
// live owner. Packet ingress, lookups and cleanup use the same source deadline.
func (p *Processor) scheduleScopedCompletion(key string, lifetime callregistry.Lifetime, reason callregistry.EndReason, grace time.Duration) {
	p.mu.Lock()
	state := p.calls[key]
	if p.janitorClosed || state == nil || state.info.Lifetime != lifetime || state.completion != nil {
		p.mu.Unlock()
		return
	}
	now := p.config.ObservationClock.Now()
	base := now
	if reason == callregistry.EndTimeout {
		base = state.lastUpdated.Add(p.config.CallTimeout)
	}
	completion := &scopedCompletion{deadline: base.Add(grace), reason: reason, armed: true}
	state.completion = completion
	delay := completion.deadline.Sub(now)
	if delay > 0 && !p.config.ObservationClock.Replay() {
		completion.wakeup = time.AfterFunc(delay, func() { p.finishCompletionIfDue(key, lifetime, completion) })
	}
	p.mu.Unlock()
	if delay <= 0 {
		p.finishCompletionIfDue(key, lifetime, completion)
	}
}

type scopedCompletion struct {
	deadline     time.Time
	wakeup       *time.Timer
	reason       callregistry.EndReason
	continuation scopedContinuation
	armed        bool
}

type scopedContinuation uint8

const (
	noContinuation scopedContinuation = iota
	continueWithInvite
	continueWithForkAnswer
	retainFailureACK
)

func (s *callState) completionDue(now time.Time) bool {
	return s.completion != nil && s.completion.armed && !now.Before(s.completion.deadline)
}

func (s *callState) completionExpired(clock *observationclock.Clock) bool {
	return s.completion != nil && s.completionDue(clock.Now())
}

func (p *Processor) finishCompletionIfDue(key string, lifetime callregistry.Lifetime, completion *scopedCompletion) {
	p.eventMu.Lock()
	defer p.eventMu.Unlock()
	p.mu.Lock()
	state := p.calls[key]
	if state == nil || state.info.Lifetime != lifetime || state.completion != completion || !state.completionExpired(p.config.ObservationClock) {
		p.mu.Unlock()
		return
	}
	p.retireNativeOriginLocked(state, p.config.ObservationClock.Now())
	state.release()
	delete(p.calls, key)
	delete(p.pendingCompletion, key)
	p.mu.Unlock()
	p.registry.Remove(key, completion.reason)
}
