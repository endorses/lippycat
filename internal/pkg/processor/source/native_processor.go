package source

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// NativePacketProcessor owns original packets before local application matching.
// ProcessPacket returns true only when the ordinary packet path should continue.
// FinishCapture joins every asynchronous publication before returning.
type NativePacketProcessor interface {
	ProcessPacket(capture.PacketInfo) bool
	FinishCapture(context.Context) error
}

// NativePolicyOwner joins asynchronous completed-message publication at the
// existing live capture-policy boundary, then starts fresh framing after the
// processor has settled old custody and the new policy is published.
type NativePolicyOwner interface {
	QuiescePolicy(context.Context) error
	ResumePolicy(context.Context) error
}

// ErrRetainedSelectionRejected reports an intentionally unselected original.
var ErrRetainedSelectionRejected = errors.New("retained local packet selection rejected")

// SetNativePacketProcessor installs a composition-owned processor before capture
// or at an already joined finite replay boundary. Ownership must be fresh for
// each pass; the source finishes it before downstream settlement and rearm.
func (s *LocalSource) SetNativePacketProcessor(owner NativePacketProcessor) error {
	return s.setNativePacketProcessor(owner, false)
}

// SetReportingNativePacketProcessor installs an owner wired to RecordNativeAnalysisLoss.
// An installed reporting owner can measure zero before its first loss.
func (s *LocalSource) SetReportingNativePacketProcessor(owner NativePacketProcessor) error {
	return s.setNativePacketProcessor(owner, true)
}

func (s *LocalSource) setNativePacketProcessor(owner NativePacketProcessor, reportsAnalysisLoss bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if owner == nil || s.stopped {
		return errors.New("native packet processor requires an open source and non-nil owner")
	}
	if s.started {
		if !s.IsFiniteReplay() || s.batchingDone == nil {
			return errors.New("native packet processor cannot change during capture")
		}
		select {
		case <-s.batchingDone:
		default:
			return errors.New("native packet processor requires a joined replay boundary")
		}
	}
	if err := s.validateNativePacketProcessorLocked(); err != nil {
		return err
	}
	s.nativePacketProcessor = owner
	s.nativePacketFinished = false
	s.stats.counterMu.Lock()
	s.stats.nativePrequeueRefusalsKnown = true
	s.stats.nativeAnalysisLossKnown = reportsAnalysisLoss
	s.stats.counterMu.Unlock()
	return nil
}

// Native reconstruction represents ordinary generic, TLS, DNS, HTTP, or email selection.
// Other selectors must retain their own independent admission paths rather than
// being silently bypassed by a completed-message permission.
func (s *LocalSource) validateNativePacketProcessorLocked() error {
	if s.config.ProtocolMode != "" && s.config.ProtocolMode != "generic" && s.config.ProtocolMode != "tls" && s.config.ProtocolMode != "dns" && s.config.ProtocolMode != "http" && s.config.ProtocolMode != "email" {
		return errors.New("native packet processing requires generic, TLS, DNS, HTTP, or email source mode")
	}
	if s.tcpAssembler != nil || s.tcpInjectionChan != nil || s.learnedRuntime != nil || s.remoteMediaResolver != nil || s.config.RADIUSMatcher != nil || s.voipProcessor != nil || s.dnsProcessor != nil || s.voipPolicies != (capturepolicy.CapturePolicies{}) {
		return errors.New("native packet processing cannot bypass another local protocol or capture-policy selector")
	}
	return nil
}

// PublishRetainedPacket transfers an original and its bounded selection custody
// into the normal local batch queue. validate supplies completed-message
// authority and is checked now, at publication, and before consumer side effects.
// It may populate process-local selection evidence, but cannot manufacture a
// signed capture-policy artifact. release is consumed on every exit, exactly once.
// Success denotes collector admission, not later guarded publication or delivery.
func (s *LocalSource) PublishRetainedPacket(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
	var once sync.Once
	done := func() {
		once.Do(func() {
			if release != nil {
				release()
			}
		})
	}
	s.mu.Lock()
	ctx, stopped := s.ctx, s.stopped
	installed := s.nativePacketProcessor != nil
	err := s.validateNativePacketProcessorLocked()
	s.mu.Unlock()
	if err != nil {
		done()
		return err
	}
	if stopped || ctx == nil {
		done()
		return errors.New("local native capture is not active")
	}
	if err := ctx.Err(); err != nil {
		done()
		return err
	}
	if validate == nil {
		done()
		return ErrRetainedSelectionRejected
	}
	packet, err := convertPacketInfoChecked(info)
	if err != nil {
		s.recordNormalizationFailure(err, false)
		done()
		return fmt.Errorf("convert retained original: %w", err)
	}
	packet.Metadata = metadata
	envelope, err := s.normalizeObservedLocalPacket(packet, info)
	if err != nil {
		s.recordNormalizationFailure(err, false)
		done()
		return fmt.Errorf("normalize retained original: %w", err)
	}
	envelope.ReleaseRetainedPacket = done
	check := queuedPolicyCheck{evaluate: func(envelope *pipeline.PacketEnvelope) (bool, bool) {
		allowed := validate(envelope)
		// Ordinary native selection cannot attach transport authority to an original.
		if len(envelope.CaptureSelectionProof) != 0 || envelope.LearnedCaptureEvidence != nil {
			return false, false
		}
		return allowed, !allowed && ordinarySelectionEvidence(envelope)
	}}
	if allowed, _ := check.evaluate(envelope); !allowed {
		if installed {
			s.mu.Lock()
			if !s.stopped && ctx.Err() == nil {
				s.stats.add(&s.stats.nativePrequeueRefusals, 1)
			}
			s.mu.Unlock()
		}
		envelope.ReleaseForwardingPayload()
		return ErrRetainedSelectionRejected
	}
	// Native composition excludes VoIP/SMS routing. Its owner reports refused
	// originals, while the checked gateway preserves finite errors and cleanup.
	return s.appendEnvelopeWithPolicyCheck(envelope, nil, nil, check, false)
}

func (s *LocalSource) advanceNativeObservation(info capture.PacketInfo) error {
	s.mu.Lock()
	owner := s.nativePacketProcessor
	s.mu.Unlock()
	if owner == nil {
		return nil
	}
	if s.IsFiniteReplay() {
		if !info.ObservationTimeKnown {
			return nil
		}
		if observer, ok := owner.(interface{ AdvanceReplayObservation(time.Time) error }); ok {
			return observer.AdvanceReplayObservation(info.ObservationTime)
		}
		return nil
	}
	if observer, ok := owner.(interface{ AdvanceObservation() error }); ok {
		return observer.AdvanceObservation()
	}
	return nil
}

// DrainPacketsBeforeNativeCompletion settles earlier finite raw observations
// before admitting a completed message to their shared analysis timeline.
// The finite source has one ordered input consumer. No borrowed message
// bytes or authority are stored on the packet queue.
func (s *LocalSource) DrainPacketsBeforeNativeCompletion() error {
	if !s.IsFiniteReplay() {
		return nil
	}
	s.mu.Lock()
	ctx, stopped := s.ctx, s.stopped
	s.mu.Unlock()
	if stopped || ctx == nil {
		return errors.New("local native capture is not active")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.sendBatch()
	processed := make(chan struct{})
	barrier := &PacketBatch{SourceID: s.SourceID(), AfterProcess: []func(){func() { close(processed) }}}
	select {
	case s.batches <- barrier:
	case <-ctx.Done():
		return ctx.Err()
	}
	return waitDone(ctx, processed)
}

func (s *LocalSource) finishNativeCapture() error {
	s.mu.Lock()
	owner := s.nativePacketProcessor
	at, known := s.finalObservation, s.finalObservationKnown
	if owner == nil || s.nativePacketFinished {
		s.mu.Unlock()
		return nil
	}
	s.nativePacketFinished = true
	s.mu.Unlock()
	var result error
	if s.IsFiniteReplay() && known {
		if observer, ok := owner.(interface{ RecordFinalReplayObservation(time.Time) error }); ok {
			result = observer.RecordFinalReplayObservation(at)
		}
		if observer, ok := owner.(interface{ AdvanceReplayObservation(time.Time) error }); ok {
			result = errors.Join(result, observer.AdvanceReplayObservation(at))
		}
	}
	// Cancellation already releases blocked queue sends. Join before Batches can
	// close or a replay callback can replace the owner; no publication may escape.
	return errors.Join(result, owner.FinishCapture(context.Background()))
}

// RecordNativeAnalysisLoss separates failed analysis from lost original records.
// A refusal involving no originals must not manufacture packet loss.
func (s *LocalSource) RecordNativeAnalysisLoss(reason string, originals uint64) {
	if originals != 0 {
		s.stats.recordNativeAnalysisLostOriginals(originals)
	}
	logger.Debug("Native packet analysis incomplete", "reason", reason, "originals", originals)
}
