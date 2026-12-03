package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// appendEnvelopeDirect linearizes every local packet path with capture-policy grouping.
// Empty policy is a distinct ordinary group; it cannot inherit a neighboring
// learned packet's signed capture snapshot.
func (s *LocalSource) appendEnvelopeDirect(envelope *pipeline.PacketEnvelope, policy []byte, after func(), check func(*pipeline.PacketEnvelope) bool, classification ...selectionCheckClassification) {
	// Legacy callers receive admission failures through existing source counters
	// and finite completion errors rather than a return value.
	if err := s.appendEnvelopeWithPolicyCheck(envelope, policy, after, selectionPolicyCheck(check, classification...), true); err != nil {
		return
	}
}

// appendEnvelopeDirectChecked returns only collector admission failures. Once
// inserted, later queue/consumer guards retain their independent lifetimes.
// recordDrop is false when a native owner reports the refused original through
// RecordNativeAnalysisLoss; recording it here too would count the same loss twice.
func (s *LocalSource) appendEnvelopeDirectChecked(envelope *pipeline.PacketEnvelope, policy []byte, after func(), check func(*pipeline.PacketEnvelope) bool, recordDrop bool) error {
	return s.appendEnvelopeWithPolicyCheck(envelope, policy, after, selectionPolicyCheck(check), recordDrop)
}

// queuedPolicyCheck keeps the traffic decision and its diagnostic classification
// together. A failed validity check must not masquerade as policy withdrawal.
type queuedPolicyCheck struct {
	evaluate func(*pipeline.PacketEnvelope) (allowed, selectionRefusal bool)
}

type selectionCheckClassification uint8

const (
	ordinarySelectionCheck selectionCheckClassification = iota
	opaqueSelectionCheck
)

func selectionPolicyCheck(check func(*pipeline.PacketEnvelope) bool, classification ...selectionCheckClassification) queuedPolicyCheck {
	if check == nil {
		return queuedPolicyCheck{}
	}
	classify := len(classification) == 0 || classification[0] == ordinarySelectionCheck
	return queuedPolicyCheck{evaluate: func(envelope *pipeline.PacketEnvelope) (bool, bool) {
		allowed := check(envelope)
		// Opaque proof validators do not expose whether false means withdrawal
		// or invalid authority. Keep those failures in the legacy aggregate.
		return allowed, !allowed && classify && ordinarySelectionEvidence(envelope)
	}}
}

func ordinarySelectionEvidence(envelope *pipeline.PacketEnvelope) bool {
	return pipeline.ValidateCaptureEvidence(envelope) == nil && !envelope.SelectionRevalidationOpaque && !envelope.HasCaptureEvidence() &&
		envelope.RADIUS == nil && (envelope.LocalSelection == nil || envelope.LocalSelection.RemoteSignalling == nil)
}

func (s *LocalSource) appendEnvelopeWithPolicyCheck(envelope *pipeline.PacketEnvelope, policy []byte, after func(), check queuedPolicyCheck, recordDrop bool) error {
	if envelope == nil {
		if after != nil {
			after()
		}
		return nil
	}
	if envelope.FragmentOriginals != nil && envelope.Source.Kind == pipeline.SourceLiveCapture {
		original := check.evaluate
		check.evaluate = func(packet *pipeline.PacketEnvelope) (bool, bool) {
			if !s.fragmentPolicy.allows(packet.FragmentOriginals.PhysicalPolicyGeneration()) {
				return false, false
			}
			if original == nil {
				return true, false
			}
			allowed, refused := original(packet)
			return allowed && s.fragmentPolicy.allows(packet.FragmentOriginals.PhysicalPolicyGeneration()), refused
		}
	}
	err := envelope.ReserveForwardingPayload(s.forwardingPayloadPool)
	if envelope.NativeLiveUDPOriginals != nil && envelope.FragmentOriginals == nil && (errors.Is(err, payloadbudget.ErrFull) || errors.Is(err, payloadbudget.ErrTooLarge)) {
		envelope.NativeLiveUDPOriginals = nil
		err = envelope.ReserveForwardingPayload(s.forwardingPayloadPool)
	}
	if group := envelope.NativeLiveUDPOriginals; group != nil && envelope.FragmentOriginals == nil {
		generation := group.PhysicalPolicyGeneration()
		original := check.evaluate
		check.evaluate = func(packet *pipeline.PacketEnvelope) (bool, bool) {
			current := s.fragmentPolicy.allows(generation)
			if original != nil {
				if allowed, refused := original(packet); !allowed {
					return false, refused
				}
			}
			if !current || !s.fragmentPolicy.allows(generation) {
				packet.NativeLiveUDPOriginals = nil
			}
			return true, false
		}
	}
	if errors.Is(err, payloadbudget.ErrFull) && len(s.config.OfflineFiles) > 0 {
		err = s.waitFiniteForwardingPayload(envelope)
	}
	if err != nil {
		finite := len(s.config.OfflineFiles) > 0
		if payloadbudget.IsCapacityError(err) || errors.Is(err, ErrFinitePayloadCoexistence) {
			s.stats.recordPayloadRefusal(recordDrop && !finite)
		} else if recordDrop && !finite {
			s.stats.AddDropped(1)
		}
		if finite {
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				s.finitePayloadFailed.Store(true)
				s.recordOfflineError(fmt.Errorf("finite forwarding payload admission: %w", err))
				// Accepted predecessors remain deliverable even when they have not
				// reached the batch-size/timeout threshold. Publish before inducing
				// cancellation, outside batch and policy locks; external cancellation
				// still interrupts a blocked finite publication.
				s.sendBatch()
				if s.cancel != nil {
					s.cancel()
				}
			} else {
				s.stats.addShutdownDiscards(1)
			}
		}
		envelope.ReleaseForwardingPayload()
		if after != nil {
			after()
		}
		return err
	}
	s.stats.AddForwarded(uint64(len(envelope.Data)))
	var completions []func()
	s.policyBatchMu.Lock()

	s.batchMu.Lock()
	changed := len(s.currentBatch) > 0 && !bytes.Equal(s.currentBatchSignedCapturePolicy, policy)
	s.batchMu.Unlock()
	if changed {
		if complete := s.publishBatch(); complete != nil {
			completions = append(completions, complete)
		}
	}
	s.batchMu.Lock()
	s.currentBatchSignedCapturePolicy = append([]byte(nil), policy...)
	s.currentBatch = append(s.currentBatch, envelope)
	s.observeStaging()
	if check.evaluate != nil {
		if s.currentBatchPolicyChecks == nil {
			s.currentBatchPolicyChecks = make(map[*pipeline.PacketEnvelope]queuedPolicyCheck)
		}
		s.currentBatchPolicyChecks[envelope] = check
	}
	if after != nil {
		s.currentBatchAfterProcess = append(s.currentBatchAfterProcess, after)
	}
	count := len(s.currentBatch)
	s.batchMu.Unlock()
	s.policyBatchMu.Unlock()
	s.finitePayload.notify()
	for _, complete := range completions {
		complete()
	}
	// A terminal parser can wait for AfterProcess before closing injection.
	// Flush that retained callback outside the policy lock, without relying on
	// batch timeout or EOF (which may itself be waiting for the callback).
	if count >= s.config.BatchSize || (len(s.config.OfflineFiles) > 0 && after != nil) {
		s.sendBatch()
	}
	return nil
}
