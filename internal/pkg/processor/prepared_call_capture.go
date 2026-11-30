//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

type preparedCallIdentity struct{ node, session, transport, physical string }
type bestEffortPreparedKey struct {
	node      string
	transport packetwire.BestEffortReplayIdentity
}

// preparedCallCapture owns one explicitly joined file pass. Private local
// preparation retains its single-owner contract; authenticated reliable ingress
// has one bounded owner per full raw session identity. Physical file facts
// select nested analysis clocks, never transport or authorization ownership.
type preparedCallCapture struct {
	mu                                     sync.Mutex
	processor                              *Processor
	external                               bool
	sessionKey                             currentPacketKey
	bestEffort                             bestEffortPreparedKey
	admitLI                                func() (func(), error)
	joinLI                                 func(context.Context) error
	identity                               preparedCallIdentity
	scope                                  string
	eventScope                             observationscope.Scope
	inflight                               uint64
	sealed, finishing, finished, abandoned bool
}

func preparedCallFacts(batch *source.PacketBatch) (preparedCallIdentity, observationscope.Scope, error) {
	if batch == nil || batch.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
		return preparedCallIdentity{}, observationscope.Scope{}, packetwire.ErrOfflineProvenanceUnsupported
	}
	if err := packetreceipt.ValidIdentity(&data.RawPacketIdentity{SourceId: batch.SourceID, ProducerSessionId: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, DestinationId: "prepared", AckScope: "receiver"}); err != nil {
		return preparedCallIdentity{}, observationscope.Scope{}, fmt.Errorf("prepared call ingress: %w", err)
	}
	identity := preparedCallIdentity{node: batch.SourceID, session: batch.ProducerSessionID, transport: batch.CaptureEpoch}
	var scope observationscope.Scope
	for _, envelope := range batch.Envelopes {
		if envelope == nil {
			return preparedCallIdentity{}, observationscope.Scope{}, errors.New("nil prepared call envelope")
		}
		if envelope.Source.PacketProvenance == nil {
			continue
		}
		current := envelope.Source.ObservationScope
		if !current.Available() || current.CaptureEpoch() == "" {
			return preparedCallIdentity{}, observationscope.Scope{}, errors.New("prepared call capture requires a known physical epoch")
		}
		if identity.physical != "" && identity.physical != current.CaptureEpoch() {
			return preparedCallIdentity{}, observationscope.Scope{}, errors.New("prepared call batch has unrelated physical epochs")
		}
		identity.physical, scope = current.CaptureEpoch(), current
	}
	if identity.physical == "" {
		return preparedCallIdentity{}, observationscope.Scope{}, errors.New("prepared call capture requires file records")
	}
	return identity, scope, nil
}

func (p *Processor) beginPreparedCallCapture(batch *source.PacketBatch) (*preparedCallCapture, error) {
	return p.beginPreparedCallCaptureForSession(batch, nil)
}

func (p *Processor) beginPreparedCallCaptureForSession(batch *source.PacketBatch, rawIdentity *data.RawPacketIdentity) (*preparedCallCapture, error) {
	return p.beginPreparedCallCaptureOwned(batch, rawIdentity, nil)
}

func (p *Processor) beginPreparedCallCaptureForBestEffort(batch *source.PacketBatch, transport packetwire.BestEffortReplayIdentity) (*preparedCallCapture, error) {
	return p.beginPreparedCallCaptureOwned(batch, nil, &transport)
}

func (key bestEffortPreparedKey) validate(batch *source.PacketBatch) error {
	if batch == nil || batch.SourceID != key.node || batch.ProducerSessionID != key.transport.ProducerSessionID || batch.CaptureEpoch != key.transport.CaptureEpoch || !batch.HistoricalReplay || len(batch.Envelopes) == 0 {
		return errors.New("best-effort replay requires historical file data from the prepared transport owner")
	}
	for _, envelope := range batch.Envelopes {
		if envelope == nil || envelope.Source.PacketProvenance == nil {
			return errors.New("best-effort replay requires physical provenance for every packet")
		}
	}
	return nil
}

// prepareBestEffortCallScopes freezes the common call namespace before a peer
// may receive replay readiness. It cannot re-key a live legacy call owner.
func (p *Processor) prepareBestEffortCallScopes() error {
	return p.prepareBestEffortCallScopesWithLiveKeys(false)
}

// A distributed processor that can accept replay reserves its internal call
// key space before ingress. Ordinary live keys still use their original form.
func (p *Processor) prepareBestEffortReplayStartup() error {
	_, distributed := p.packetSource.(*source.GRPCSource)
	if !distributed || !p.config.TLSEnabled || !p.config.TLSClientAuth ||
		(p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents()) {
		return nil
	}
	return p.prepareBestEffortCallScopesWithLiveKeys(true)
}

func (p *Processor) prepareBestEffortCallScopesWithLiveKeys(preserveLegacyLiveKeys bool) error {
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if p.preparedCallsClosing || p.callAggregator == nil || p.sessionOutputManager == nil {
		return errors.New("best-effort replay analysis is unavailable")
	}
	if err := p.checkPreparedCallScopesLocked(); err != nil {
		return err
	}
	return p.enablePreparedCallScopesLocked(preserveLegacyLiveKeys)
}

func (p *Processor) beginPreparedCallCaptureOwned(batch *source.PacketBatch, rawIdentity *data.RawPacketIdentity, bestEffort *packetwire.BestEffortReplayIdentity) (*preparedCallCapture, error) {
	identity, scope, err := preparedCallFacts(batch)
	if err != nil {
		return nil, err
	}
	projection, err := batch.ToProcessingProtoBatchE()
	if err != nil {
		return nil, err
	}
	if _, err := validatePreparedPacketFacts(batch, projection.Packets); err != nil {
		return nil, err
	}
	var sessionKey currentPacketKey
	var bestEffortKey bestEffortPreparedKey
	external := rawIdentity != nil || bestEffort != nil
	parts := []string{identity.node, identity.session, identity.transport, identity.physical}
	if rawIdentity != nil {
		if err := packetreceipt.ValidIdentity(rawIdentity); err != nil {
			return nil, err
		}
		if rawIdentity.SourceId != identity.node || rawIdentity.ProducerSessionId != identity.session || rawIdentity.CaptureEpoch != identity.transport {
			return nil, errors.New("file replay transport owner mismatch")
		}
		sessionKey = captureRecordKey(rawIdentity, 0)
		parts = []string{rawIdentity.SourceId, rawIdentity.ProducerSessionId, rawIdentity.CaptureEpoch, rawIdentity.DestinationId, rawIdentity.AckScope}
	} else if bestEffort != nil {
		if _, err := bestEffort.OpenBatch(identity.node); err != nil {
			return nil, err
		}
		bestEffortKey = bestEffortPreparedKey{node: identity.node, transport: *bestEffort}
		if err := bestEffortKey.validate(batch); err != nil {
			return nil, err
		}
		// Distinct from the five fields of a durable session owner.
		parts = []string{identity.node, identity.session, identity.transport, "best-effort"}
	}
	var key []byte
	for _, part := range parts {
		key = binary.BigEndian.AppendUint64(key, uint64(len(part)))
		key = append(key, part...)
	}
	prefix := "replay/prepared-v1/"
	if bestEffort != nil {
		prefix = bestEffortPreparedOwnerPrefix
	} else if external {
		prefix = remotePreparedOwnerPrefix
	}
	owner := prefix + base64.RawURLEncoding.EncodeToString(key)
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if rawIdentity != nil {
		if existing := p.preparedSessions[sessionKey]; existing != nil {
			if existing.identity != identity {
				return nil, errors.New("file replay physical identity changed within transport session")
			}
			return existing, nil
		}
		if p.packetCustody == nil || len(p.preparedSessions) >= p.packetCustody.store.SessionLimit() {
			return nil, errors.New("file replay session capacity unavailable")
		}
	} else if bestEffort != nil {
		if existing := p.preparedBestEffort[bestEffortKey]; existing != nil {
			if existing.identity != identity {
				return nil, errors.New("file replay physical identity changed within transport session")
			}
			return existing, nil
		}
		// Best-effort ownership shares the existing bounded call-analysis clocks
		// and remains independent of whether durable custody is configured.
		if p.callAggregator == nil || p.sessionOutputManager == nil {
			return nil, errors.New("best-effort replay analysis is unavailable")
		}
	}
	if p.preparedCallsClosing || !external && (p.preparedCallScopes.Load() || p.preparedCalls != nil) {
		return nil, errors.New("prepared call capture admission is closed or already owned")
	}
	if err := p.checkPreparedCallScopesLocked(); err != nil {
		return nil, err
	}
	if !external && p.correlatedCallSubscribers.Load() != 0 {
		return nil, errors.New("prepared file call status has no negotiated external profile")
	}
	// Imported passes do not yet supply the logical LI replay identity and
	// joined delivery callbacks used by the native repeated-capture path.
	if !external && (p.config.LIEnabled || p.isLIEnabled()) {
		return nil, errors.New("prepared file calls require joined LI delivery ownership")
	}
	var eventOwner string
	if external {
		eventOwner = owner
	}
	if err := p.checkPreparedProtocolEvents(batch, projection.Packets, eventOwner); err != nil {
		return nil, err
	}
	if p.callAggregator != nil && !p.callAggregator.BeginCaptureAnalysis(owner) {
		return nil, errors.New("prepared call clock capacity unavailable")
	}
	if err := p.enablePreparedCallScopesLocked(false); err != nil {
		if p.callAggregator != nil {
			p.callAggregator.FinishCaptureAnalysis(owner)
		}
		return nil, err
	}
	if p.callCorrelator != nil {
		p.callCorrelator.BeginCaptureAnalysis(owner)
	}
	capture := &preparedCallCapture{processor: p, identity: identity, scope: owner, eventScope: scope, external: external, sessionKey: sessionKey, bestEffort: bestEffortKey}
	if bestEffort != nil {
		if p.preparedBestEffort == nil {
			p.preparedBestEffort = make(map[bestEffortPreparedKey]*preparedCallCapture)
		}
		p.preparedBestEffort[bestEffortKey] = capture
	} else if rawIdentity == nil {
		p.preparedCalls = capture
		p.preparedCallsPrivate = true
	} else {
		if p.preparedSessions == nil {
			p.preparedSessions = make(map[currentPacketKey]*preparedCallCapture)
		}
		p.preparedSessions[sessionKey] = capture
		p.preparedExternalCalls = true
	}
	if external {
		p.initializePreparedLI(capture)
	}
	return capture, nil
}

func (p *Processor) checkPreparedCallScopesLocked() error {
	if p.preparedCallScopes.Load() {
		return nil
	}
	if p.callProcessingStarted || p.callAggregator != nil && len(p.callAggregator.GetCalls()) != 0 || p.callCorrelator != nil && len(p.callCorrelator.GetCorrelatedCalls()) != 0 {
		return errors.New("prepare call identity before packet processing starts")
	}
	if p.callLifecycle != nil {
		p.callLifecycle.mu.Lock()
		busy := len(p.callLifecycle.active) != 0 || len(p.callLifecycle.finalizing) != 0 || len(p.callLifecycle.tombstones) != 0
		p.callLifecycle.mu.Unlock()
		if busy {
			return errors.New("prepare call identity before lifecycle admission")
		}
	}
	return nil
}

func (p *Processor) enablePreparedCallScopesLocked(preserveLegacyLiveKeys bool) error {
	if p.preparedCallScopes.Load() {
		return nil
	}
	if err := p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID); err != nil {
		return err
	}
	p.preparedLegacyLiveKeys.Store(preserveLegacyLiveKeys)
	p.preparedCallScopes.Store(true)
	return nil
}

func (p *Processor) admitPreparedCallBatch(batch *source.PacketBatch, capture *preparedCallCapture) (func(), error) {
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if len(batch.Envelopes) > 0 {
		p.callProcessingStarted = true
	}
	batch.CallAnalysisOwner = ""
	if capture == nil {
		if p.preparedCallScopes.Load() && batch.OfflineProvenanceVersion != 0 || p.preparedCallsPrivate && batch.HistoricalReplay {
			return nil, errors.New("file processing requires the active prepared call capture")
		}
		return nil, nil
	}
	if p.preparedCallsClosing || !p.ownsPreparedCaptureLocked(capture) {
		return nil, errors.New("prepared call capture is not active")
	}
	if capture.bestEffort.node != "" {
		if err := capture.bestEffort.validate(batch); err != nil {
			return nil, err
		}
	}
	identity, _, err := preparedCallFacts(batch)
	if err != nil {
		return nil, err
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.processor != p || capture.sealed || capture.finished || identity != capture.identity {
		return nil, errors.New("prepared call capture identity or lifetime mismatch")
	}
	if capture.inflight != 0 {
		return nil, ErrCaptureScopeUnsettled
	}
	capture.inflight++
	p.preparedCallsWG.Add(1)
	batch.CallAnalysisOwner = capture.scope
	if capture.external {
		batch.ReplayPass = 1
	}
	return func() {
		batch.CallAnalysisOwner = ""
		capture.mu.Lock()
		capture.inflight--
		capture.mu.Unlock()
		p.preparedCallsWG.Done()
	}, nil
}

func (capture *preparedCallCapture) ProcessBatch(batch *source.PacketBatch) error {
	if batch == nil {
		return errors.New("prepared call batch is nil")
	}
	capture.mu.Lock()
	p := capture.processor
	capture.mu.Unlock()
	if p == nil {
		defer batch.ReleaseForwardingPayloads()
		defer batch.RunAfterProcess()
		return errors.New("prepared call capture is retired")
	}
	return p.processBatchCheckedWithCalls(batch, capture)
}

// Finish seals admission first and checks for joined synchronous consumers. A
// callback can retry this nonblocking boundary without waiting for itself.
func (capture *preparedCallCapture) Finish(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	capture.mu.Lock()
	if capture.abandoned {
		capture.mu.Unlock()
		return ErrCallLifecycleShutdown
	}
	if capture.finished {
		capture.mu.Unlock()
		return nil
	}
	p := capture.processor
	capture.mu.Unlock()
	p.callCompositionMu.Lock()
	capture.mu.Lock()
	if capture.finished {
		capture.mu.Unlock()
		p.callCompositionMu.Unlock()
		return nil
	}
	if capture.abandoned || p.preparedCallsClosing || !p.ownsPreparedCaptureLocked(capture) {
		capture.mu.Unlock()
		p.callCompositionMu.Unlock()
		return ErrCallLifecycleShutdown
	}
	capture.sealed = true
	if capture.inflight != 0 || capture.finishing {
		capture.mu.Unlock()
		p.callCompositionMu.Unlock()
		return ErrCaptureScopeUnsettled
	}
	capture.finishing = true
	scope, identity, eventScope := capture.scope, capture.identity, capture.eventScope
	p.preparedCallsWG.Add(1)
	capture.mu.Unlock()
	p.callCompositionMu.Unlock()
	defer p.preparedCallsWG.Done()
	defer func() { capture.mu.Lock(); capture.finishing = false; capture.mu.Unlock() }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if capture.external && capture.joinLI != nil {
		if err := capture.joinLI(ctx); err != nil {
			return err
		}
	}
	if !capture.external {
		if err := p.finishLICapturePass(ctx, scope); err != nil {
			return err
		}
	}
	if err := p.sessionOutputManager.FinishCaptureScope(scope); err != nil {
		return err
	}
	if p.callLifecycle != nil {
		if err := p.callLifecycle.FinalizeCaptureScope(scope); err != nil {
			return err
		}
	}
	p.eventAnalysisMu.RLock()
	if p.eventRuntime != nil {
		var err error
		if capture.external {
			err = p.eventRuntime.FinishPreparedCaptureForOwner(scope)
		} else {
			err = p.eventRuntime.FinishPreparedCapture(eventScope)
		}
		p.eventAnalysisMu.RUnlock()
		if err != nil {
			return err
		}
	} else {
		p.eventAnalysisMu.RUnlock()
	}
	if p.eventDispatcher != nil {
		if err := p.eventDispatcher.Flush(ctx); err != nil {
			return err
		}
	}
	if p.upstreamEventRouter != nil {
		nodeID, _ := p.eventSource(identity.node)
		if err := p.upstreamEventRouter.WaitForSourceCustody(ctx, nodeID); err != nil {
			return fmt.Errorf("settle prepared upstream events: %w", err)
		}
	}
	if p.pcapWriter != nil {
		if err := p.pcapWriter.Flush(ctx); err != nil {
			return err
		}
	}
	if p.autoRotatePcapWriter != nil {
		if err := p.autoRotatePcapWriter.Flush(); err != nil {
			return err
		}
	}
	p.radiusMu.Lock()
	if p.radiusCapture != nil {
		key := radiusFileOwnerKey(scope, identity.node, identity.session, identity.physical)
		if owner := p.radiusCapture.LookupReplayOwner(key); owner != nil {
			if err := p.radiusCapture.RetireReplayOwner(owner); err != nil {
				p.radiusMu.Unlock()
				return err
			}
		}
	}
	p.radiusMu.Unlock()
	p.retireCallAnalysisScope(scope)
	p.callCompositionMu.Lock()
	if capture.bestEffort.node != "" {
		delete(p.preparedBestEffort, capture.bestEffort)
	} else if capture.external {
		delete(p.preparedSessions, capture.sessionKey)
	} else if p.preparedCalls == capture {
		p.preparedCalls = nil
	}
	capture.mu.Lock()
	capture.processor, capture.finished = nil, true
	capture.identity, capture.eventScope, capture.scope = preparedCallIdentity{}, observationscope.Scope{}, ""
	capture.mu.Unlock()
	p.callCompositionMu.Unlock()
	return nil
}

func (p *Processor) sealPreparedCallAdmission() {
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	p.preparedCallsClosing = true
	for _, capture := range p.preparedCaptureOwnersLocked() {
		capture.mu.Lock()
		capture.sealed = true
		capture.mu.Unlock()
	}
}

// Shutdown abandons incomplete ownership after every accepted processing and
// explicit finish attempt has joined. It does not claim a successful source EOF.
func (p *Processor) abandonPreparedCalls() {
	p.preparedCallsWG.Wait()
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	for _, capture := range p.preparedCaptureOwnersLocked() {
		capture.mu.Lock()
		p.retireCallAnalysisScope(capture.scope)
		capture.processor, capture.abandoned = nil, true
		capture.identity, capture.eventScope, capture.scope = preparedCallIdentity{}, observationscope.Scope{}, ""
		capture.mu.Unlock()
		p.preparedCalls = nil
	}
	clear(p.preparedSessions)
	clear(p.preparedBestEffort)
}

func (p *Processor) ownsPreparedCaptureLocked(c *preparedCallCapture) bool {
	if c.bestEffort.node != "" {
		return p.preparedBestEffort[c.bestEffort] == c
	}
	if c.external {
		return p.preparedSessions[c.sessionKey] == c
	}
	return p.preparedCalls == c
}
func (p *Processor) preparedCaptureOwnersLocked() []*preparedCallCapture {
	owners := make([]*preparedCallCapture, 0, len(p.preparedSessions)+len(p.preparedBestEffort)+1)
	if p.preparedCalls != nil {
		owners = append(owners, p.preparedCalls)
	}
	for _, capture := range p.preparedSessions {
		owners = append(owners, capture)
	}
	for _, capture := range p.preparedBestEffort {
		owners = append(owners, capture)
	}
	return owners
}

func (p *Processor) preparedExternalCaptureForScopeLocked(scope string) *preparedCallCapture {
	for _, capture := range p.preparedSessions {
		if capture.scope == scope {
			return capture
		}
	}
	for _, capture := range p.preparedBestEffort {
		if capture.scope == scope {
			return capture
		}
	}
	return nil
}
