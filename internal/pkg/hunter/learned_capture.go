//go:build hunter || all

package hunter

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voiprules "github.com/endorses/lippycat/internal/pkg/voip/learnedrules"
)

func (h *Hunter) configureLearnedCapture() error {
	runtime := h.config.LearnedRuntime
	if len(h.config.LearnedAdapters) > 0 && h.config.BPFFilter != "" {
		return errors.New("mixed learned capture cannot advertise a restrictive capture filter")
	}
	if runtime == nil {
		return nil
	}
	if h.config.BPFFilter != "" || h.config.RADIUSOnly || h.config.RADIUSMatcher != nil {
		return errors.New("generic learned capture requires an unrestricted generic capture path")
	}
	if h.config.MediaAdmission != nil {
		return errors.New("generic learned capture does not support a specialized capture admission profile")
	}
	if h.config.ForwardMode == "events" {
		return errors.New("learned packet evidence requires packet forwarding")
	}
	if !h.config.TLSEnabled || h.config.TLSSkipVerify || h.config.TLSCertFile == "" || h.config.TLSKeyFile == "" {
		return errors.New("learned capture requires verified mutual TLS")
	}
	if h.mediaRules != nil {
		if h.mediaRules.runtime != runtime {
			return errors.New("VoIP and learned capture must share one runtime")
		}
		return nil
	}
	cfg := runtime.Configuration()
	if cfg.HunterID != h.config.HunterID || cfg.ProcessorID == "" {
		return core.ErrScope
	}
	settings, err := (mediarules.Settings{}).Normalize()
	if err != nil {
		return err
	}
	settings.ProcessorID = cfg.ProcessorID
	settings.MaxRules, settings.MaxBytes, settings.MaxEndpoints, settings.MaxEndpointsPerRule = cfg.MaxRules, cfg.MaxBytes, cfg.MaxEndpoints, cfg.MaxEndpointsPerRule
	settings.MaxLifetime, settings.ClockUncertainty = cfg.MaxLifetime, cfg.ClockUncertainty
	domains := mediaadmission.DefaultConfig()
	domains.InterfaceDomains = make(map[string]mediaadmission.DomainID)
	for _, iface := range h.config.Interfaces {
		if domain, ok := runtime.Domain(iface); ok {
			domains.InterfaceDomains[iface] = mediaadmission.DomainID(domain)
		}
	}
	legacy := settings.StoreConfig(cfg.ProcessorID, cfg.HunterID, domains.Domains(), nil)
	h.mediaRules = &hunterMediaRules{runtime: runtime, store: mediarules.Wrap(runtime.Store, legacy), settings: settings, hunterID: cfg.HunterID, domains: domains}
	return nil
}

func (h *Hunter) learnedCaptureRuntime() *core.Runtime {
	if h.config.LearnedRuntime != nil {
		return h.config.LearnedRuntime
	}
	if len(h.config.LearnedAdapters) > 0 && h.mediaRules != nil {
		return h.mediaRules.runtime
	}
	return nil
}

func (h *Hunter) learnedCaptureEnvelope(info capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
	runtime := h.learnedCaptureRuntime()
	if runtime == nil {
		return nil, nil
	}
	mixedVoIP := h.config.VoIPMode && h.mediaRules != nil
	var callSequence uint64
	if mixedVoIP {
		callSequence = runtime.Store.PublicationSequence()
	}
	envelope := h.convertPacket(info)
	selected, err := captureadapter.SelectForForwarding(runtime, envelope)
	if err != nil {
		fallback := h.independentLearnedFallback(info, envelope)
		if fallback == nil {
			return nil, err
		}
		return fallback, nil
	}
	if !selected {
		return nil, nil
	}
	envelope.Source.NodeID = h.config.HunterID
	if h.applicationFilter != nil {
		if selected, ids, proof := h.applicationFilter.MatchPacketWithSelectionProof(info.Packet); selected {
			envelope.DirectMatchedFilterIDs = append([]string(nil), ids...)
			envelope.LocalSelection.Direct = pipeline.SelectionTokenSet(proof)
		}
	}
	metadata := protocolmeta.Enrich(info.Packet, nil, false)
	if mixedVoIP {
		// A call first installed after candidate selection cannot own this
		// observation. Both projections must come from the same publication.
		if association, ok := h.mediaRules.resolveMedia(info.Packet, info.Interface, true); ok && runtime.Store.PublicationSequence() == callSequence {
			if metadata == nil {
				metadata = &data.PacketMetadata{}
			}
			metadata.Sip = &data.SIPMetadata{CallId: association.CallID}
			envelope.InheritedMatchedFilterIDs = append([]string(nil), association.InheritedFilterIDs...)
			envelope.LocalSelection.RemoteMedia = association.MediaSelectionToken
		}
	}
	if metadata != nil {
		err := grpcadapter.SetMetadataWithPool(envelope, metadata, h.forwardingPayloadPool)
		if err != nil {
			return nil, err
		}
	}
	envelope.MatchedFilterIDs = stableFilterIDUnion(envelope.DirectMatchedFilterIDs, envelope.InheritedMatchedFilterIDs)
	envelope.CurrentCaptureSelection = func() bool {
		if envelope.LearnedCaptureEvidence == nil {
			return h.retainIndependentLearnedDirect(envelope)
		}
		return h.learnedCaptureAllowed(envelope)
	}
	return envelope, nil
}

func (h *Hunter) learnedCaptureAllowed(envelope *pipeline.PacketEnvelope) bool {
	runtime := h.learnedCaptureRuntime()
	if runtime == nil || pipeline.ValidateCaptureEvidence(envelope) != nil {
		return false
	}
	local := envelope.LocalSelection
	recheckCall := local != nil && local.RemoteMedia != ([32]byte{}) && !local.LearnedMediaProof
	var callSequence uint64
	var callCurrent bool
	if recheckCall && h.mediaRules != nil {
		callSequence = runtime.Store.PublicationSequence()
		current, unique := h.mediaRules.resolveMediaRule(envelope.Packet(), envelope.Source.InterfaceName, true, local.RemoteMedia)
		callCurrent = unique && current.MediaSelectionToken == local.RemoteMedia
	}
	if !captureadapter.ValidateLocalCurrent(runtime.Store, envelope, h.config.HunterID) {
		// A protected artifact cannot be downgraded. An ordinary binding can
		// disappear while its separately captured direct predicate survives.
		return !captureadapter.HasMediaProof(envelope.LearnedCaptureEvidence) && h.retainIndependentLearnedDirect(envelope)
	}
	if recheckCall && (!callCurrent || runtime.Store.PublicationSequence() != callSequence) {
		// The original references still select a raw observation. Attribution
		// requires the original unique owner in that same publication.
		envelope.CallLifecycleRejected = true
		envelope.Metadata = nil
		envelope.InheritedMatchedFilterIDs = nil
		envelope.MatchedFilterIDs = append([]string(nil), envelope.DirectMatchedFilterIDs...)
		local.RemoteMedia = [32]byte{}
	}
	protected := false
	for _, candidate := range envelope.LearnedCaptureEvidence.Candidates {
		proof := candidate.GetLegacyMediaRule()
		if len(proof) == 0 {
			continue
		}
		if _, _, err := voiprules.BindingFromLegacyCandidate(candidate); err != nil {
			return false
		}
		rule, decodeErr := filterpolicy.DecodeMediaRule(proof)
		if decodeErr != nil || rule.Call == nil || h.filterManager == nil {
			return false
		}
		inherited := append([]string(nil), envelope.InheritedMatchedFilterIDs...)
		for _, ref := range rule.Call.SelectionGrants {
			inherited = stableFilterIDUnion(inherited, []string{ref.Id})
		}
		selected := &pipeline.PacketEnvelope{Data: envelope.Data, LinkType: envelope.LinkType, CaptureTime: envelope.CaptureTime, Source: envelope.Source, CaptureSelectionProof: proof, DirectMatchedFilterIDs: envelope.DirectMatchedFilterIDs, InheritedMatchedFilterIDs: inherited, MatchedFilterIDs: stableFilterIDUnion(envelope.DirectMatchedFilterIDs, inherited)}
		if !h.filterManager.CaptureSelectionProofAllowed(selected) {
			return false
		}
		protected = true
	}
	// An ordinary binding is not a new LI capture grant. Preserve the existing
	// independently selected filter boundary when no exact protected proof exists.
	if h.config.FilterPolicy.Owner == "li" && !protected {
		return h.filterManager != nil && h.filterManager.CaptureSelectionAllowed(envelope.MatchedFilterIDs)
	}
	return true
}

func (h *Hunter) retainIndependentLearnedDirect(envelope *pipeline.PacketEnvelope) bool {
	local := envelope.LocalSelection
	if local == nil || local.LearnedMediaProof || local.LearnedBindings == ([32]byte{}) || h.applicationFilter == nil || len(envelope.CaptureSelectionProof) != 0 {
		return false
	}
	matched, ids := h.applicationFilter.CurrentSelection(capturepolicy.FilterSelectionProof(local.Direct))
	if !matched || h.config.FilterPolicy.Owner == "li" && (h.filterManager == nil || !h.filterManager.CaptureSelectionAllowed(ids)) {
		return false
	}
	envelope.ClearLearnedCaptureEvidence()
	local.RemoteMedia = [32]byte{}
	envelope.DirectMatchedFilterIDs = ids
	envelope.InheritedMatchedFilterIDs = nil
	envelope.MatchedFilterIDs = append([]string(nil), ids...)
	envelope.Metadata = nil
	envelope.CallLifecycleRejected = true
	return true
}

func validateGenericCaptureFilters(filters []*management.Filter) error {
	for _, filter := range filters {
		if filter != nil && filter.Enabled && filter.Type == management.FilterType_FILTER_BPF {
			return errors.New("generic learned capture cannot install a restrictive dynamic BPF filter")
		}
	}
	return nil
}

// Independent selectors may still retain raw traffic after learned overflow,
// but cannot recover the legacy resolver's truncated call ownership.
func (h *Hunter) independentLearnedFallback(info capture.PacketInfo, envelope *pipeline.PacketEnvelope) *pipeline.PacketEnvelope {
	if h.applicationFilter == nil {
		return nil
	}
	matched, ids, proof := h.applicationFilter.MatchPacketWithSelectionProof(info.Packet)
	if !matched {
		return nil
	}
	envelope.CaptureSelectionProof = nil
	envelope.ClearLearnedCaptureEvidence()
	envelope.InheritedMatchedFilterIDs = nil
	envelope.DirectMatchedFilterIDs = append([]string(nil), ids...)
	envelope.MatchedFilterIDs = append([]string(nil), ids...)
	envelope.CallLifecycleRejected = true
	envelope.LocalSelection = (&pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}).Clone()
	envelope.CurrentCaptureSelection = func() bool { matched, _ := h.applicationFilter.CurrentSelection(proof); return matched }
	return envelope
}
