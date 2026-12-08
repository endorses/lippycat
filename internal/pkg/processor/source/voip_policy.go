package source

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// SetCapturePolicies configures VoIP source selection independently of central
// call tracking. It must run before source capture starts.
func (s *LocalSource) SetCapturePolicies(p capturepolicy.CapturePolicies, resolver capturepolicy.RemoteMediaResolver) error {
	normalized, err := p.Normalize()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("VoIP capture policies must be configured before source start")
	}
	if s.config.ProtocolMode != "voip" {
		return errors.New("independent signalling/media policies require VoIP source mode")
	}
	s.voipPolicies = normalized
	s.remoteMediaResolver = resolver
	s.smsPolicyOwner = new(byte)
	return nil
}

func policySIPMetadata(event sharedsip.Event) *data.PacketMetadata {
	return &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: event.CallID, FromUser: event.FromUser, ToUser: event.ToUser, FromTag: event.FromTag, ToTag: event.ToTag, FromUri: event.FromURI, ToUri: event.ToURI, Method: event.Method, CseqMethod: event.CSeqMethod, CseqNumber: event.CSeqNumber, ViaBranch: event.ViaBranch, ResponseCode: uint32(event.ResponseCode), MediaPorts: sharedsip.MediaPorts(event.SDP), PAssertedIdentity: event.PAssertedIdentity}}
}

// policyPacket consumes non-default VoIP policies before legacy local ownership
// and packet-level selectors can create an independent media allowance.
type policyCapture struct {
	releaseSIPResult  func()
	afterProcess      func()
	callRejected      bool
	callRetired       bool
	callSignalingOnly bool

	retention     *sipretention.Lease
	metadataOwner *sipretention.Owner

	signedCapturePolicy []byte
	packet              *data.CapturedPacket
	observed            capture.PacketInfo
	envelope            *pipeline.PacketEnvelope
	check               func(*pipeline.PacketEnvelope) bool
}

func (s *LocalSource) policyPacket(info capture.PacketInfo, injected *InjectedPacket) (bool, *policyCapture) {
	s.mu.Lock()
	policies, remote, filter, voipProc := s.voipPolicies, s.remoteMediaResolver, s.appFilter, s.voipProcessor
	localRequired := s.localSIPSelectionRequired
	s.mu.Unlock()
	if policies == (capturepolicy.CapturePolicies{}) || policies == (capturepolicy.CapturePolicies{Signalling: capturepolicy.SignallingMatched, Media: capturepolicy.MediaLocal}) {
		return false, nil
	}
	packet := info.Packet
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return true, nil
	}
	transport := packet.TransportLayer()
	payload := transport.LayerPayload()
	isMedia := false
	if _, udp := transport.(*layers.UDP); udp && len(payload) >= 8 && payload[0]>>6 == 2 {
		isMedia = len(payload) >= 12 || payload[1] >= 192 && payload[1] <= 223
	}
	if isMedia {
		if policies.Media != capturepolicy.MediaProcessor {
			return false, nil
		}
		if remote == nil {
			return true, nil
		}
		association, ok := remote.ResolveMedia(packet, info.Interface)
		if !ok || association.CallID == "" {
			return true, nil
		}
		if localRequired && (voipProc == nil || !voipProc.LocalDialogQualifiedInfo(info, association.CallID, association.FromTag, association.ToTag)) {
			return true, nil
		}
		association = association.Clone()
		result, err := convertPacketInfoChecked(info)
		if err != nil {
			logger.Error("Convert VoIP original representation", "error", err)
			s.recordNormalizationFailure(err, true)
			return true, nil
		}
		result.Metadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: association.CallID}}
		if len(payload) >= 12 && !(payload[1] >= 192 && payload[1] <= 223) {
			result.Metadata.Rtp = &data.RTPMetadata{Ssrc: binary.BigEndian.Uint32(payload[8:12]), PayloadType: uint32(payload[1] & 0x7f), Sequence: uint32(binary.BigEndian.Uint16(payload[2:4])), Timestamp: binary.BigEndian.Uint32(payload[4:8])}
		}
		result.CaptureSelectionProof = append([]byte(nil), association.CaptureSelectionProof...)
		result.InheritedMatchedFilterIds = composeFilterIDs(association.InheritedFilterIDs, nil)
		result.MatchedFilterIds = append([]string(nil), result.InheritedMatchedFilterIds...)
		return true, &policyCapture{packet: result, observed: info, check: s.policyReleaseCheck(info, nil, &association, true, nil)}
	}
	options := sharedsip.ParseOptions{Timestamp: packet.Metadata().Timestamp, SourceIP: packet.NetworkLayer().NetworkFlow().Src().String(), DestinationIP: packet.NetworkLayer().NetworkFlow().Dst().String()}
	owner := s.sipRetention
	if injected != nil && injected.SIPRetentionOwner != nil {
		owner = injected.SIPRetentionOwner
	}
	payloadCost, metadataCost, costErr := sipretention.ParseWorkspaceCost(payload)
	if costErr != nil {
		s.ReportSIPRetentionError(costErr)
		return true, nil
	}
	parsedClaim, costErr := owner.TryReserve(payloadCost, metadataCost)
	if costErr != nil {
		s.ReportSIPRetentionError(costErr)
		return true, nil
	}
	transferred := false
	defer func() {
		if !transferred {
			parsedClaim.Release()
		}
	}()
	event, err := sharedsip.Parse(payload, options)
	if err != nil || event.CallID == "" || len(event.CallID) > 1024 || strings.ContainsAny(event.CallID, "\x00\r\n") {
		if policies.Media == capturepolicy.MediaProcessor {
			return true, nil
		}
		return false, nil
	}
	if localRequired && (injected == nil && (voipProc == nil || !voipProc.LocalSIPAllowedInfo(info, event)) || injected != nil && !injected.LocalSIPSelected) {
		return true, nil
	}
	direct := true
	var directIDs, inherited []string
	var originalDirect *capturepolicy.FilterSelectionProof
	if injected != nil && policies.Media == capturepolicy.MediaProcessor && injected.RemoteSignallingEvaluated {
		frozen := injected.DirectSignallingProof
		originalDirect = &frozen
		direct, directIDs = currentTCPDirect(filter, frozen)
	} else if filter != nil {
		direct, directIDs = filter.MatchPacketWithIDs(packet)
	}
	selected := direct
	var lifetime callregistry.Lifetime
	var rejected, retired, signalingOnly bool
	var nativeResult *voipprocessor.SourceProcessResult
	var proof *capturepolicy.RemoteCallAssociation
	if policies.Media == capturepolicy.MediaLocal {
		if injected != nil {
			lifetime = injected.CallLifetime
			rejected, retired = injected.CallLifecycleRejected, injected.CallLifecycleRetired
			signalingOnly = injected.CallLifecycleSignalingOnly
			selected = direct || lifetime != (callregistry.Lifetime{})
		} else if voipProc != nil {
			result := voipProc.ProcessPacketInfoForOutput(info)
			defer result.Release()
			nativeResult = result
			selected = result != nil && result.IsVoIPPacket() && result.GetMetadata() != nil && result.GetMetadata().Sip != nil
			if result != nil {
				lifetime = result.GetCallLifetime()
				rejected, retired = result.CallLifecycleVerdict()
				signalingOnly = result.CallLifecycleSignalingOnly()
				if evaluated, matched, ids := result.FilterVerdict(); evaluated {
					direct, directIDs = matched, ids
				}
			}
		}
		key := s.filterCacheKeyForPacket(event.CallID, info, lifetime)
		if selected && direct && len(directIDs) > 0 && key != "" && !rejected {
			s.storeCallSelection(key, composeFilterIDs(s.cachedFilterIDsForCall(key), directIDs), packet)
		}
		if selected {
			inherited = s.cachedFilterIDsForCall(key)
		}
	} else if remote != nil {
		var association capturepolicy.RemoteCallAssociation
		var ok bool
		if injected != nil && injected.RemoteSignallingEvaluated {
			if original := injected.RemoteSignalling; original != nil {
				association, ok = original.ResolveCurrent(remote, &event, packet, info.Interface)
				ok = ok && original.SameSelection(association)
			}
		} else {
			association, ok = remote.ResolveSignalling(event, packet, info.Interface)
		}
		if ok && association.CallID == event.CallID {
			selected = true
			inherited = association.InheritedFilterIDs
			current := association.Clone()
			proof = &current
		}
	}
	if localRequired && injected == nil && voipProc != nil && (policies.Media == capturepolicy.MediaProcessor || policies.Signalling == capturepolicy.SignallingAll && !selected) {
		voipProc.ObserveQualifiedLocalSIPInfo(info, event, selected || policies.Signalling == capturepolicy.SignallingAll, parsedClaim)
	}
	if policies.Signalling == capturepolicy.SignallingNone || policies.Signalling == capturepolicy.SignallingMatched && !selected {
		return true, nil
	}
	result, err := convertPacketInfoChecked(info)
	if err != nil {
		logger.Error("Convert VoIP original representation", "error", err)
		s.recordNormalizationFailure(err, true)
		return true, nil
	}
	result.Metadata = policySIPMetadata(event)
	result.DirectMatchedFilterIds = composeFilterIDs(directIDs, nil)
	result.InheritedMatchedFilterIds = composeFilterIDs(inherited, nil)
	result.MatchedFilterIds = composeFilterIDs(directIDs, inherited)
	transferred = true
	accepted := &policyCapture{packet: result, observed: info, retention: parsedClaim, metadataOwner: owner,
		callRejected: rejected, callRetired: retired, callSignalingOnly: signalingOnly}
	if nativeResult != nil {
		accepted.afterProcess = nativeResult.TakeAfterProcess()
	}
	if policies.Media == capturepolicy.MediaProcessor {
		required := policies.Signalling == capturepolicy.SignallingMatched && (originalDirect != nil || !direct)
		accepted.check = s.policyReleaseCheck(info, &event, proof, required, originalDirect)
	}
	return true, accepted
}

func currentTCPDirect(filter ApplicationFilter, frozen capturepolicy.FilterSelectionProof) (bool, []string) {
	if matcher, ok := filter.(capturepolicy.SelectionProofMatcher); ok && len(frozen) != 0 {
		return matcher.CurrentSelection(frozen)
	}
	return false, nil
}

func (s *LocalSource) appendPolicyPacket(accepted *policyCapture, after func()) {
	if accepted != nil && accepted.afterProcess != nil {
		after = accepted.afterProcess
	}
	releaseTransferred := false
	defer func() {
		if !releaseTransferred && accepted != nil {
			if accepted.envelope != nil {
				accepted.envelope.ReleaseForwardingPayload()
			}
			accepted.retention.Release()
			if accepted.releaseSIPResult != nil {
				accepted.releaseSIPResult()
			}
		}
	}()

	if accepted == nil || accepted.packet == nil && accepted.envelope == nil {
		if after != nil {
			after()
		}
		return
	}
	var encodedClaim *sipretention.Lease
	if accepted.packet != nil && accepted.envelope == nil {
		var reserveErr error
		encodedClaim, reserveErr = s.reserveSIPMetadata(accepted.metadataOwner, accepted.packet.Metadata, false)
		if reserveErr != nil {
			s.ReportSIPRetentionError(reserveErr)
			accepted.retention.Release()
			if after != nil {
				after()
			}
			return
		}
	}
	envelope := accepted.envelope
	var err error
	if envelope == nil {
		if accepted.observed.Packet != nil {
			envelope, err = s.normalizeObservedLocalPacket(accepted.packet, accepted.observed)
		} else if len(s.config.OfflineFiles) > 0 {
			err = errors.New("offline policy packet lacks original capture provenance")
		} else {
			// Retain compatibility for legacy in-process policy products.
			envelope, err = s.normalizeLocalPacket(accepted.packet)
		}
	}
	if err != nil {
		s.recordNormalizationFailure(err, true)
		encodedClaim.Release()
		accepted.retention.Release()
		logger.Error("Normalize local policy packet", "error", err)
		if after != nil {
			after()
		}
		return
	}
	if encodedClaim != nil {
		envelope.SIPRetention = encodedClaim
	}
	envelope.CallLifecycleRejected = envelope.CallLifecycleRejected || accepted.callRejected
	envelope.CallLifecycleRetired = envelope.CallLifecycleRetired || accepted.callRetired
	envelope.CallLifecycleSignalingOnly = envelope.CallLifecycleSignalingOnly || accepted.callSignalingOnly
	if accepted.retention != nil || accepted.releaseSIPResult != nil {
		previousRelease := envelope.ReleaseSIPResult
		envelope.ReleaseSIPResult = func() {
			accepted.retention.Release()
			if accepted.releaseSIPResult != nil {
				accepted.releaseSIPResult()
			}
			if previousRelease != nil {
				previousRelease()
			}
		}
	}
	releaseTransferred = true
	// Remote resolver/proof booleans do not expose whether refusal means a
	// withdrawn selection or invalid authority, even without serialized proof.
	s.appendEnvelope(envelope, accepted.signedCapturePolicy, after, accepted.check, opaqueSelectionCheck)
}

// A signed media grant must cover each physical capture instant selected for
// forensic output. The reconstructed datagram establishes the endpoint and RTP
// facts shared by its admitted contributors, including noninitial fragments.
func fragmentMediaProofCurrent(envelope *pipeline.PacketEnvelope, verifier capturepolicy.RemoteMediaProofValidator, proof []byte) bool {
	group := envelope.FragmentOriginals
	if group == nil {
		return true
	}
	if verifier == nil {
		return false
	}
	for i := 0; i < group.Len(); i++ {
		_, _, ci, _, known := group.Record(i)
		if !known || !verifier.ValidateMediaProof(envelope.Packet(), envelope.Source.InterfaceName, proof, ci.Timestamp) {
			return false
		}
	}
	return group.Len() > 0
}

// Each check lives only as long as its queued packet. A replacement rule for the
// same visible Call-ID cannot relabel that packet as a new call incarnation.
func (s *LocalSource) policyReleaseCheck(info capture.PacketInfo, event *sharedsip.Event, proof *capturepolicy.RemoteCallAssociation, required bool, originalDirect *capturepolicy.FilterSelectionProof) func(*pipeline.PacketEnvelope) bool {
	s.mu.Lock()
	resolver := s.remoteMediaResolver
	s.mu.Unlock()
	packet, iface := info.Packet, info.Interface
	return func(envelope *pipeline.PacketEnvelope) bool {
		var current capturepolicy.RemoteCallAssociation
		valid := false
		if proof != nil {
			current, valid = proof.ResolveCurrent(resolver, event, packet, iface)
		}
		valid = valid && proof != nil && proof.SameSelection(current)
		if valid && event == nil && len(proof.CaptureSelectionProof) > 0 {
			verifier, ok := resolver.(capturepolicy.RemoteMediaProofValidator)
			valid = ok && bytes.Equal(envelope.CaptureSelectionProof, proof.CaptureSelectionProof) && verifier.ValidateMediaProof(packet, iface, proof.CaptureSelectionProof, envelope.CaptureTime) && fragmentMediaProofCurrent(envelope, verifier, proof.CaptureSelectionProof)
		}
		direct := false
		if originalDirect != nil {
			s.mu.Lock()
			filter := s.appFilter
			s.mu.Unlock()
			var ids []string
			direct, ids = currentTCPDirect(filter, *originalDirect)
			envelope.DirectMatchedFilterIDs = composeFilterIDs(ids, nil)
		}
		if !valid && !direct && required {
			return false
		}
		envelope.InheritedMatchedFilterIDs = nil
		if !valid {
			envelope.CaptureSelectionProof = nil
		}
		if valid {
			envelope.InheritedMatchedFilterIDs = composeFilterIDs(current.InheritedFilterIDs, nil)
		}
		envelope.MatchedFilterIDs = composeFilterIDs(envelope.DirectMatchedFilterIDs, envelope.InheritedMatchedFilterIDs)
		return true
	}
}

func (s *LocalSource) storeCallSelection(key string, ids []string, packet gopacket.Packet) {
	cached := cachedFilterIDs{filterIDs: ids, storedAt: s.ObservationClock().Now()}
	if matcher, ok := s.appFilter.(capturepolicy.SelectionProofMatcher); ok {
		matched, currentIDs, proof := matcher.MatchPacketWithSelectionProof(packet)
		if !matched {
			return
		}
		prior, _ := s.callFilterCache.Load(key)
		cached.proof = capturepolicy.MergeCurrentProofs(matcher, prior.proof, proof)
		cached.filterIDs = composeFilterIDs(currentIDs, s.cachedFilterIDsForCall(key))
	}
	s.callFilterCache.Store(key, cached)
}

// SetLocalSIPSelectionRequired fences every local bypass before capture starts.
func (s *LocalSource) SetLocalSIPSelectionRequired(required bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started && s.localSIPSelectionRequired != required {
		return errors.New("local SIP selection must be configured before source start")
	}
	s.localSIPSelectionRequired = required
	return nil
}
