package source

import (
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

// liveTCPSelection projects original direct and sticky alternatives separately.
// Only source admission may remember a new direct observation for this call.
func (s *LocalSource) liveTCPSelection(callID string, info capture.PacketInfo, lifetime callregistry.Lifetime, original *LocalSignallingSelection) func(*pipeline.PacketEnvelope, bool) bool {
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	iface := info.Interface
	var scope string
	if processor != nil && callID != "" && lifetime != (callregistry.Lifetime{}) {
		var err error
		scope, err = processor.CorrelationKeyForPacketInfo(info)
		if err != nil {
			logger.Error("Resolve local TCP SIP selection scope", "error", err)
			processor = nil
		}
	} else {
		processor = nil
	}
	return func(envelope *pipeline.PacketEnvelope, remember bool) bool {
		s.mu.Lock()
		filter, currentProcessor, policy := s.appFilter, s.voipProcessor, s.selectionPolicy
		s.mu.Unlock()
		direct, directIDs := currentTCPDirect(filter, original.Direct)
		var key string
		if processor != nil && processor == currentProcessor {
			key = processor.CurrentSignallingCacheKey(callID, iface, scope, lifetime)
		}
		var inherited []string
		if key != "" {
			if matcher, ok := filter.(capturepolicy.SelectionProofMatcher); ok {
				cached, _ := s.callFilterCache.Load(key)
				_, current := matcher.CurrentSelection(original.Inherited)
				for _, id := range current {
					if token, exists := cached.proof[id]; exists && token == original.Inherited[id] {
						inherited = append(inherited, id)
					}
				}
				if remember && direct && len(directIDs) > 0 {
					surviving := make(capturepolicy.FilterSelectionProof, len(directIDs))
					for _, id := range directIDs {
						surviving[id] = original.Direct[id]
					}
					merged := capturepolicy.MergeCurrentProofs(matcher, cached.proof, surviving)
					_, ids := matcher.CurrentSelection(merged)
					s.callFilterCache.Store(key, cachedFilterIDs{proof: merged, filterIDs: ids, storedAt: s.ObservationClock().Now()})
				}
			}
		}
		envelope.DirectMatchedFilterIDs = composeFilterIDs(directIDs, nil)
		envelope.InheritedMatchedFilterIDs = composeFilterIDs(inherited, nil)
		envelope.MatchedFilterIDs = composeFilterIDs(directIDs, inherited)
		if !direct && (!original.Unfiltered || filter != nil) {
			envelope.TCPOriginals = nil
			envelope.TCPOriginalOrdinals = nil
			envelope.TCPOriginalFragmentCompletions = nil
		}
		return policy.Select(callregistry.SelectionInput{
			FilterConfigured: !original.Unfiltered || filter != nil,
			DirectMatch:      direct, PreviouslySelected: len(inherited) != 0,
		})
	}
}

func (s *LocalSource) checkInjectedTCPOriginals(injected *InjectedPacket) {
	if len(injected.PacketInfo.TCPOriginals) == 0 || s.IsFiniteReplay() {
		return
	}
	if !s.config.RetainLiveTCPOriginals || !s.fragmentPolicy.allows(injected.TCPOriginalsGeneration) {
		injected.PacketInfo.TCPOriginals = nil
		injected.PacketInfo.TCPOriginalOrdinals = nil
		injected.PacketInfo.TCPOriginalFragmentCompletions = nil
	}
}

// The logical SIP message keeps its ordinary release rules. A superseded
// physical observation can no longer replace it in a PCAP sink.
func (s *LocalSource) withTCPOriginalsCheck(injected InjectedPacket, check func(*pipeline.PacketEnvelope) bool) func(*pipeline.PacketEnvelope) bool {
	proof := injected.NativeLiveTCPProvenance
	attested := proof != (packetview.LiveTCPProvenance{})
	if s.IsFiniteReplay() || len(injected.PacketInfo.TCPOriginals) == 0 && !attested {
		return check
	}
	generation := injected.TCPOriginalsGeneration
	return func(packet *pipeline.PacketEnvelope) bool {
		if check != nil && !check(packet) {
			return false
		}
		if !s.fragmentPolicy.allows(generation) {
			packet.TCPOriginals = nil
			packet.TCPOriginalOrdinals = nil
			packet.TCPOriginalFragmentCompletions = nil
		}
		if attested {
			if len(packet.TCPOriginals) == 0 || generation != proof.PolicyGeneration {
				packet.NativeLiveTCPProvenance = packetview.LiveTCPProvenance{}
				packet.NativeLiveTCPOriginalsRetired = true
			} else {
				packet.NativeLiveTCPProvenance = proof
			}
		}
		return true
	}
}
