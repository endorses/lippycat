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

// preparedCallCapture owns one explicitly joined file pass. A Processor admits
// one such owner for its lifetime; retiring a pass does not rotate its event
// timeline or permit reuse of retained call generations. Its handle, rather
// than packet claims, admits call output. This internal preparation does not
// negotiate any ingress or downstream profile.
type preparedCallCapture struct {
	mu                                     sync.Mutex
	processor                              *Processor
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
	var key []byte
	for _, part := range []string{identity.node, identity.session, identity.transport, identity.physical} {
		key = binary.BigEndian.AppendUint64(key, uint64(len(part)))
		key = append(key, part...)
	}
	owner := "replay/prepared-v1/" + base64.RawURLEncoding.EncodeToString(key)
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if p.preparedCallsClosing || p.preparedCallScopes.Load() || p.preparedCalls != nil {
		return nil, errors.New("prepared call capture admission is closed or already owned")
	}
	if !p.preparedCallScopes.Load() {
		if p.callProcessingStarted || p.callAggregator != nil && len(p.callAggregator.GetCalls()) != 0 || p.callCorrelator != nil && len(p.callCorrelator.GetCorrelatedCalls()) != 0 {
			return nil, errors.New("prepare call identity before packet processing starts")
		}
		if p.callLifecycle != nil {
			p.callLifecycle.mu.Lock()
			busy := len(p.callLifecycle.active) != 0 || len(p.callLifecycle.finalizing) != 0 || len(p.callLifecycle.tombstones) != 0
			p.callLifecycle.mu.Unlock()
			if busy {
				return nil, errors.New("prepare call identity before lifecycle admission")
			}
		}
	}
	if p.correlatedCallSubscribers.Load() != 0 {
		return nil, errors.New("prepared file call status has no negotiated external profile")
	}
	// Imported passes do not yet supply the logical LI replay identity and
	// joined delivery callbacks used by the native repeated-capture path.
	if p.config.LIEnabled || p.isLIEnabled() {
		return nil, errors.New("prepared file calls require joined LI delivery ownership")
	}
	if err := p.checkPreparedProtocolEvents(batch, projection.Packets); err != nil {
		return nil, err
	}
	if p.callAggregator != nil && !p.callAggregator.BeginCaptureAnalysis(owner) {
		return nil, errors.New("prepared call clock capacity unavailable")
	}
	if err := p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID); err != nil {
		if p.callAggregator != nil {
			p.callAggregator.FinishCaptureAnalysis(owner)
		}
		return nil, err
	}
	if p.callCorrelator != nil {
		p.callCorrelator.BeginCaptureAnalysis(owner)
	}
	capture := &preparedCallCapture{processor: p, identity: identity, scope: owner, eventScope: scope}
	p.preparedCalls = capture
	p.preparedCallScopes.Store(true)
	return capture, nil
}

func (p *Processor) admitPreparedCallBatch(batch *source.PacketBatch, capture *preparedCallCapture) (func(), error) {
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if len(batch.Envelopes) > 0 {
		p.callProcessingStarted = true
	}
	batch.CallAnalysisOwner = ""
	if capture == nil {
		if p.preparedCallScopes.Load() && (batch.OfflineProvenanceVersion != 0 || batch.HistoricalReplay) {
			return nil, errors.New("file processing requires the active prepared call capture")
		}
		return nil, nil
	}
	if p.preparedCallsClosing || p.preparedCalls != capture {
		return nil, errors.New("prepared call capture is not active")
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
	if capture.abandoned || p.preparedCallsClosing || p.preparedCalls != capture {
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
	if err := p.finishLICapturePass(ctx, scope); err != nil {
		return err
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
		err := p.eventRuntime.FinishPreparedCapture(eventScope)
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
	if p.preparedCalls == capture {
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
	if capture := p.preparedCalls; capture != nil {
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
	if capture := p.preparedCalls; capture != nil {
		capture.mu.Lock()
		p.retireCallAnalysisScope(capture.scope)
		capture.processor, capture.abandoned = nil, true
		capture.identity, capture.eventScope, capture.scope = preparedCallIdentity{}, observationscope.Scope{}, ""
		capture.mu.Unlock()
		p.preparedCalls = nil
	}
}
