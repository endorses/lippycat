package source

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// SetLearnedRuntime installs the same typed runtime used by remote hunters.
// validate is additionally required whenever a binding carries protected proof.
func (s *LocalSource) SetLearnedRuntime(runtime *core.Runtime, validate func(*pipeline.PacketEnvelope) bool, policy ...func() ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if (s.config.BPFFilter != "" && !s.learnedBaseUnrestricted) || (s.config.ProtocolMode != "" && s.config.ProtocolMode != "generic" && s.config.ProtocolMode != "voip") {
		return errors.New("generic learned runtime requires an unrestricted generic local capture path")
	}
	if runtime == nil || runtime.Configuration().HunterID != s.SourceID() {
		return core.ErrScope
	}
	if s.config.BPFFilter != "" {
		protocols := runtime.Configuration().SupportedProtocols
		if s.config.ProtocolMode != "voip" || len(protocols) != 1 || protocols[0] != core.UDP {
			return errors.New("transport exclusion is only supported for UDP learned capture")
		}
	}
	if s.started {
		return errors.New("learned runtime must be configured before local capture starts")
	}
	if len(policy) > 1 {
		return core.ErrInvalid
	}
	s.learnedRuntime, s.validateLearnedProof = runtime, validate
	s.smsPolicyOwner = new(byte)
	s.learnedPolicySnapshot = nil
	if len(policy) == 1 {
		s.learnedPolicySnapshot = policy[0]
	}
	domains := make(map[string]mediaadmission.DomainID)
	for _, list := range s.config.Interfaces {
		for _, name := range strings.Split(list, ",") {
			name = strings.TrimSpace(name)
			if domain, ok := runtime.Domain(name); ok {
				domains[name] = mediaadmission.DomainID(domain)
			}
		}
	}
	// File display sources use the reader's basename, while full paths and
	// argument domains remain on each envelope's physical provenance.
	for _, path := range s.config.OfflineFiles {
		name := filepath.Base(path)
		if domain, ok := runtime.Domain(name); ok {
			domains[name] = mediaadmission.DomainID(domain)
		}
	}
	s.SetObservationDomains(domains)
	return nil
}

func (s *LocalSource) learnedPacket(info capture.PacketInfo) (*policyCapture, error) {
	s.mu.Lock()
	runtime, proofValidator, filter, remote, policy := s.learnedRuntime, s.validateLearnedProof, s.appFilter, s.remoteMediaResolver, s.learnedPolicySnapshot
	s.mu.Unlock()
	if runtime == nil {
		return nil, nil
	}
	packet, err := convertPacketInfoChecked(info)
	if err != nil {
		return nil, err
	}
	packet.Metadata = protocolmeta.Enrich(info.Packet, packet.Metadata, s.config.IncludeHTTPHeaders)
	envelope, err := s.normalizeObservedLocalPacket(packet, info)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			envelope.ReleaseForwardingPayload()
		}
	}()
	mixedVoIP := s.config.ProtocolMode == "voip" && remote != nil
	var captureSequence uint64
	if mixedVoIP {
		captureSequence = runtime.Store.PublicationSequence()
	}
	selected, err := captureadapter.Select(runtime, envelope)
	overflow := errors.Is(err, core.ErrCapacity)
	if err != nil && !overflow {
		return nil, err
	}
	if !selected && !overflow {
		return nil, nil
	}
	var directProof capturepolicy.FilterSelectionProof
	if matcher, ok := filter.(capturepolicy.SelectionProofMatcher); ok {
		if matched, _, proof := matcher.MatchPacketWithSelectionProof(info.Packet); matched && len(proof) > 0 {
			directProof = capturepolicy.MergeProofs(nil, proof)
		}
	}
	if overflow {
		// No member of a truncated candidate set can establish call ownership.
		// Only the original independent direct predicates may select these bytes.
		envelope.CallLifecycleRejected = true
		envelope.Metadata = nil
		check := func(current *pipeline.PacketEnvelope) bool {
			return !current.HasCaptureEvidence() && s.projectLearnedDirect(current, directProof)
		}
		if !check(envelope) {
			return &policyCapture{}, nil
		}
		transferred = true
		return &policyCapture{envelope: envelope, check: check}, nil
	}
	var media *capturepolicy.RemoteCallAssociation
	if mixedVoIP {
		if association, ok := remote.ResolveMedia(info.Packet, info.Interface); ok && runtime.Store.PublicationSequence() == captureSequence {
			captured := association.Clone()
			media = &captured
			if packet.Metadata == nil {
				packet.Metadata = &data.PacketMetadata{}
			}
			packet.Metadata.Sip = &data.SIPMetadata{CallId: association.CallID}
			envelope.InheritedMatchedFilterIDs = composeFilterIDs(association.InheritedFilterIDs, nil)
			if err := s.setPacketMetadata(envelope, packet.Metadata); err != nil {
				return nil, err
			}
		}
	}
	var capturedPolicy []byte
	if policy != nil {
		var err error
		capturedPolicy, err = policy()
		if err != nil {
			return nil, err
		}
		if len(capturedPolicy) > filterpolicy.MaxSnapshotBytes {
			return nil, core.ErrCapacity
		}
		capturedPolicy = append([]byte(nil), capturedPolicy...)
	}
	protected := captureadapter.HasMediaProof(envelope.LearnedCaptureEvidence)
	fragmentDirectOnly := false
	valid := func(current *pipeline.PacketEnvelope) bool {
		if fragmentDirectOnly {
			return !current.HasCaptureEvidence() && s.projectLearnedDirect(current, directProof)
		}
		if len(current.CaptureSelectionProof) != 0 || pipeline.ValidateCaptureEvidence(current) != nil || protected != captureadapter.HasMediaProof(current.LearnedCaptureEvidence) {
			return false
		}
		recheckCall := media != nil && !current.CallLifecycleRejected
		var callSequence uint64
		var callCurrent bool
		if recheckCall {
			callSequence = runtime.Store.PublicationSequence()
			now, ok := media.ResolveCurrent(remote, nil, current.Packet(), current.Source.InterfaceName)
			callCurrent = ok && media.SameSelection(now)
		}
		direct := s.projectLearnedDirect(current, directProof)
		referencesCurrent, fragmentTimesCovered := captureadapter.ValidateLocalFragmentSelection(runtime.Store, current, s.SourceID())
		if !referencesCurrent {
			if protected || !direct {
				return false
			}
			// Withdrawn ordinary diagnostics cannot lend call metadata or
			// inherited IDs to an independently selected raw observation.
			current.LearnedCaptureEvidence = nil
			current.CallLifecycleRejected = true
			current.InheritedMatchedFilterIDs = nil
			current.MatchedFilterIDs = current.DirectMatchedFilterIDs
			if media != nil {
				current.Metadata = nil
			}
			return true
		}
		if recheckCall && (!callCurrent || runtime.Store.PublicationSequence() != callSequence) {
			current.CallLifecycleRejected = true
			current.InheritedMatchedFilterIDs = nil
			current.MatchedFilterIDs = current.DirectMatchedFilterIDs
			current.Metadata = nil
		}
		if protected {
			if policy == nil || len(capturedPolicy) == 0 || proofValidator == nil {
				return false
			}
			currentPolicy, err := policy()
			if err != nil || !bytes.Equal(currentPolicy, capturedPolicy) || !proofValidator(current) {
				return false
			}
			if current.FragmentOriginals != nil && fragmentTimesCovered {
				validator, _ := remote.(capturepolicy.RemoteMediaProofValidator)
				for _, candidate := range current.LearnedCaptureEvidence.Candidates {
					if proof := candidate.GetLegacyMediaRule(); len(proof) > 0 && !fragmentMediaProofCurrent(current, validator, proof) {
						fragmentTimesCovered = false
						break
					}
				}
			}
		}
		if fragmentTimesCovered {
			return true
		}
		if !direct {
			return false
		}
		// The otherwise valid datagram proof does not cover every physical
		// member. Pin future checks to the independent original direct match.
		fragmentDirectOnly = true
		current.CallLifecycleRejected = true
		current.LearnedCaptureEvidence = nil
		current.Metadata = nil
		current.InheritedMatchedFilterIDs = nil
		current.MatchedFilterIDs = current.DirectMatchedFilterIDs
		return true
	}
	if !valid(envelope) {
		return &policyCapture{}, nil
	}
	// Keep the selected domain envelope and its immutable evidence. Routing it
	// through CapturedPacket would narrow replay timestamps and lose local facts.
	transferred = true
	return &policyCapture{envelope: envelope, check: valid, signedCapturePolicy: capturedPolicy}, nil
}

// projectLearnedDirect checks original predicate lifetimes against the current
// application owner, both at sealing and again at the final local handoff.
func (s *LocalSource) projectLearnedDirect(envelope *pipeline.PacketEnvelope, proof capturepolicy.FilterSelectionProof) bool {
	s.mu.Lock()
	matcher, ok := s.appFilter.(capturepolicy.SelectionProofMatcher)
	s.mu.Unlock()
	var selected bool
	var ids []string
	if ok && len(proof) > 0 {
		selected, ids = matcher.CurrentSelection(proof)
	}
	envelope.DirectMatchedFilterIDs = composeFilterIDs(ids, nil)
	envelope.MatchedFilterIDs = composeFilterIDs(ids, envelope.InheritedMatchedFilterIDs)
	return selected
}
