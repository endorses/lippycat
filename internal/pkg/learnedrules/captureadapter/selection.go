// Package captureadapter joins the learned runtime to packet producers without
// interpreting subject identity or inheriting protocol-specific output IDs.
package captureadapter

import (
	"bytes"
	"crypto/sha256"
	"time"

	evidence "github.com/endorses/lippycat/api/gen/learnedevidence"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// Select creates owned candidate evidence from the production runtime matcher.
// Overflow is not a selection: the retained subset cannot prove capture scope.
func Select(runtime *core.Runtime, packet *pipeline.PacketEnvelope) (bool, error) {
	return selectEvidence(runtime, packet, false)
}

// SelectForForwarding borrows proof data from the detached matcher snapshot
// until packet admission prepays and takes ownership of the evidence.
func SelectForForwarding(runtime *core.Runtime, packet *pipeline.PacketEnvelope) (bool, error) {
	return selectEvidence(runtime, packet, true)
}

func selectEvidence(runtime *core.Runtime, packet *pipeline.PacketEnvelope, forwarding bool) (bool, error) {
	if runtime == nil || packet == nil {
		return false, nil
	}
	domain, ok := runtime.Domain(packet.Source.InterfaceName)
	if !ok {
		return false, nil
	}
	candidates := runtime.Match(packet.Packet(), packet.Source.InterfaceName)
	if candidates.Overflow {
		return false, core.ErrCapacity
	}
	if len(candidates.Bindings) == 0 {
		return false, nil
	}
	e := &evidence.LearnedCaptureEvidence{Version: wire.EvidenceVersion}
	project := wire.Candidate
	if forwarding {
		project = wire.BorrowCandidate
	}
	for _, binding := range candidates.Bindings {
		if !withinCaptureInterval(binding, packet.CaptureTime) {
			return false, core.ErrInvalid
		}
		e.Candidates = append(e.Candidates, project(binding))
		if err := wire.ValidateEvidence(e, wire.DefaultEvidenceLimits); err != nil {
			return false, err
		}
	}
	lifetimes, valid := ordinaryLifetimes(runtime.Store, e, candidates.Sequence)
	if !valid {
		return false, core.ErrNotReady
	}
	if packet.LocalSelection == nil {
		packet.LocalSelection = &pipeline.LocalSelectionProof{}
	}
	packet.LocalSelection.LearnedBindings = lifetimes
	packet.LocalSelection.LearnedMediaProof = HasMediaProof(e)
	if forwarding {
		packet.BorrowLearnedCaptureEvidence(e)
	} else {
		packet.LearnedCaptureEvidence = e
	}
	packet.CaptureSelectionProof = nil
	packet.Source.ObservationDomain = uint32(domain)
	packet.Source.ObservationDomainKnown = true
	return true, nil
}

// ValidateCurrent checks all immutable references against currently authorized
// bindings and the exact packet. It never recovers absent ordinary state from a
// packet claim and never assigns a subject or output authorization.
func ValidateCurrent(store *core.Store, packet *pipeline.PacketEnvelope, sourceID string) bool {
	return validateCurrent(store, packet, sourceID, false, nil)
}

// ValidateLocalCurrent additionally checks that each ordinary binding selected
// at this producer has remained continuously available. Local tokens never
// cross the wire and do not participate in historical signed replay.
func ValidateLocalCurrent(store *core.Store, packet *pipeline.PacketEnvelope, sourceID string) bool {
	return validateCurrent(store, packet, sourceID, true, nil)
}

// ValidateLocalFragmentSelection checks the ordinary reference intervals for all
// physical records alongside the current datagram-level selection. Distinguishing
// the two lets an independent direct match survive without inferred attribution.
func ValidateLocalFragmentSelection(store *core.Store, packet *pipeline.PacketEnvelope, sourceID string) (bool, bool) {
	covered := true
	current := validateCurrent(store, packet, sourceID, true, &covered)
	return current, covered
}

func validateCurrent(store *core.Store, packet *pipeline.PacketEnvelope, sourceID string, local bool, fragmentTimesCovered *bool) bool {
	if store == nil || packet == nil || packet.LearnedCaptureEvidence == nil || sourceID == "" || !packet.Source.ObservationDomainKnown || pipeline.ValidateCaptureEvidence(packet) != nil || packet.LearnedCaptureEvidence.Overflow {
		return false
	}
	facts, ok := core.PacketFacts(packet.Packet(), core.DomainID(packet.Source.ObservationDomain))
	if !ok {
		return false
	}
	state := store.Status()
	if !state.Ready {
		return false
	}
	matches := store.MatchForSource(sourceID, facts, max(1, state.Rules+1))
	if matches.Overflow {
		return false
	}
	for _, candidate := range packet.LearnedCaptureEvidence.Candidates {
		found := false
		for _, binding := range matches.Bindings {
			if !wire.ReferenceMatches(candidate, binding) || !withinCaptureInterval(binding, packet.CaptureTime) {
				continue
			}
			scoped := false
			for _, scope := range binding.Scope {
				if scope.HunterID == sourceID && uint32(scope.Domain) == packet.Source.ObservationDomain {
					scoped = true
					break
				}
			}
			if !scoped {
				continue
			}
			switch proof := candidate.Proof.(type) {
			case *evidence.LearnedCandidate_ReferenceOnly:
				if !proof.ReferenceOnly || len(binding.Proof) > 0 {
					continue
				}
			case *evidence.LearnedCandidate_LegacyMediaRule:
				if len(binding.Proof) == 0 || !bytes.Equal(proof.LegacyMediaRule, binding.Proof) {
					continue
				}
			default:
				continue
			}
			if fragmentTimesCovered != nil && *fragmentTimesCovered && candidate.GetReferenceOnly() {
				for i := 0; i < packet.FragmentOriginals.Len(); i++ {
					_, _, ci, _, known := packet.FragmentOriginals.Record(i)
					if !known || !withinCaptureInterval(binding, ci.Timestamp) {
						*fragmentTimesCovered = false
						break
					}
				}
			}
			found = true
			break
		}
		if !found {
			return false
		}
	}
	if local {
		if packet.LocalSelection != nil && packet.LocalSelection.LearnedMediaProof != HasMediaProof(packet.LearnedCaptureEvidence) {
			return false
		}
		lifetimes, valid := ordinaryLifetimes(store, packet.LearnedCaptureEvidence, state.Sequence)
		if !valid || lifetimes != ([32]byte{}) && (packet.LocalSelection == nil || packet.LocalSelection.LearnedBindings != lifetimes) {
			return false
		}
	}
	return store.Status().Sequence == state.Sequence
}

func withinCaptureInterval(binding core.Binding, at time.Time) bool {
	return !at.IsZero() && !at.Before(binding.NotBefore) && at.Before(binding.ExpiresAt)
}

// A single fixed-size digest covers the ordered set of captured references.
// Every component token already binds the local store, rule ID and lifetime.
// Signed artifacts keep their separate custody and authorization contract.
func ordinaryLifetimes(store *core.Store, captured *evidence.LearnedCaptureEvidence, sequence uint64) ([32]byte, bool) {
	var result [32]byte
	hash := sha256.New()
	matched := false
	for _, candidate := range captured.Candidates {
		if !candidate.GetReferenceOnly() {
			continue
		}
		token, valid := store.CurrentSelectionToken(candidate.BindingId, core.Revision(candidate.BindingRevision), sequence)
		if !valid {
			return result, false
		}
		hash.Write(token[:])
		matched = true
	}
	if matched {
		hash.Sum(result[:0])
	}
	return result, true
}

// HasMediaProof identifies candidates whose signed authority must never be
// replaced by an ordinary direct selection when their validation fails.
func HasMediaProof(captured *evidence.LearnedCaptureEvidence) bool {
	for _, candidate := range captured.GetCandidates() {
		if len(candidate.GetLegacyMediaRule()) != 0 {
			return true
		}
	}
	return false
}
