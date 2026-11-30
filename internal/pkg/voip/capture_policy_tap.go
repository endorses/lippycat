//go:build tap || all

package voip

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

type tapCapturePolicy struct {
	policies CapturePolicies
	remote   RemoteMediaResolver
}

func (h *TapTCPHandler) SetCapturePolicies(p CapturePolicies, resolver RemoteMediaResolver) error {
	normalized, err := p.Normalize()
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("tap source policy must be configured before reassembly starts")
	}
	h.capturePolicy.policies, h.capturePolicy.remote = normalized, resolver
	return nil
}

type tapRemoteReceipt struct {
	event    sharedsip.Event
	proof    RemoteCallAssociation
	required bool
}

func tapFilterProvenance(env *pipeline.PacketEnvelope, direct, inherited []string) {
	env.DirectMatchedFilterIDs = stableFilterIDs(direct)
	env.InheritedMatchedFilterIDs = stableFilterIDs(inherited)
	env.MatchedFilterIDs = stableFilterIDs(append(append([]string(nil), direct...), inherited...))
}

func (h *TapTCPHandler) handlePolicySIP(info capture.PacketInfo, event *sharedsip.Event, message []byte, id string, options sharedsip.ParseOptions, retained ...*sipretention.Lease) bool {
	o := h.ensureFlow()
	if o == nil {
		return false
	}
	env := h.envelopeForPacket(info)
	input, cleanup, inputErr := policySIPInput(o, message, event, env, options, retained)
	if inputErr != nil {
		o.ReportSIPRetentionError(inputErr)
		return false
	}
	defer cleanup()
	event = input.Event
	if !h.localSIPAllowed(*event, env) {
		return false
	}

	if event.CallID != id || ValidateCallIDForSecurity(event.CallID) != nil {
		return false
	}
	direct := false
	var directIDs, inherited []string
	var directProof capturepolicy.FilterSelectionProof
	if matcher, ok := h.appFilter.(capturepolicy.SelectionProofMatcher); ok && h.capturePolicy.policies.Media == MediaProcessor {
		direct, directIDs, directProof = matcher.MatchPacketWithSelectionProof(info.Packet)
	} else if h.appFilter != nil {
		direct, directIDs = h.matchWithProof(id, info.Packet)
	} else {
		direct = containsUserInHeaders(event.Headers)
	}
	tapFilterProvenance(env, directIDs, nil)
	input.ExpectedCallID = id
	input.FilterConfigured = true
	input.DirectMatch = direct
	input.Validate = func(event sharedsip.Event) error { return ValidateCallIDForSecurity(event.CallID) }
	var result sipflow.ProcessResult
	defer func() { result.Discard() }()
	if h.capturePolicy.policies.Media == MediaLocal {
		result = o.Analyze(input)
		if result.Stage.Outcome != pipeline.OutcomeAccepted {
			if h.capturePolicy.policies.Signalling != SignallingAll || result.Stage.Outcome != pipeline.OutcomeFiltered || result.SIP.CallID == "" {
				return false
			}
			result.Discard()
			result = o.Prepare(input)
			if result.Stage.Outcome != pipeline.OutcomeAccepted {
				return false
			}
			if h.localSIPSelector.Configured() {
				if observer, ok := h.registry.(interface {
					ObserveQualifiedLocalSIP(sharedsip.Event, *pipeline.PacketEnvelope, bool, ...*sipretention.Lease) bool
				}); ok {
					observer.ObserveQualifiedLocalSIP(*event, env, true, input.Retention)
				}
			}
		}
	} else {
		// The synthesized packet still owns its envelope claim exclusively.
		// Prepare and the sink retain that claim through the last source check.
		if direct && len(directProof) != 0 {
			directProof, inputErr = retainTapDirectProof(input.EnvelopeRetention, directProof)
			if inputErr != nil {
				o.ReportSIPRetentionError(inputErr)
				return false
			}
		} else {
			directProof = nil
		}
		result = o.Prepare(input)
		if result.Stage.Outcome != pipeline.OutcomeAccepted {
			return false
		}
		selected := direct
		var receipt *tapRemoteReceipt
		if h.capturePolicy.remote != nil {
			if association, ok := h.capturePolicy.remote.ResolveSignalling(*event, info.Packet, info.Interface); ok && association.CallID == event.CallID {
				selected = true
				inherited = association.InheritedFilterIDs
				receipt = &tapRemoteReceipt{event: *event, proof: association, required: !direct && h.capturePolicy.policies.Signalling == SignallingMatched}
			}
		}
		if h.localSIPSelector.Configured() {
			if observer, ok := h.registry.(interface {
				ObserveQualifiedLocalSIP(sharedsip.Event, *pipeline.PacketEnvelope, bool, ...*sipretention.Lease) bool
			}); ok {
				observer.ObserveQualifiedLocalSIP(*event, env, selected || h.capturePolicy.policies.Signalling == SignallingAll, input.Retention)
			}
		}
		if h.capturePolicy.policies.Signalling == SignallingNone || h.capturePolicy.policies.Signalling == SignallingMatched && !selected {
			return false
		}
		tapFilterProvenance(env, directIDs, inherited)
		result.Attachment = tapAttachment{remote: receipt, directProof: directProof}
	}
	return h.dispatchSIP(o, result)
}

func retainTapDirectProof(lease *sipretention.Lease, proof capturepolicy.FilterSelectionProof) (capturepolicy.FilterSelectionProof, error) {
	payload, metadata := lease.Costs()
	cost := sipflow.RetentionCost{Payload: payload, Metadata: metadata}
	if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(capturepolicy.FilterSelectionProof(nil)))}); err != nil {
		return nil, err
	}
	for id := range proof {
		if err := cost.Add(sipflow.RetentionCost{Payload: uint64(len(id)), Metadata: uint64(unsafe.Sizeof("") + unsafe.Sizeof([32]byte{}))}); err != nil {
			return nil, err
		}
	}
	if err := lease.Resize(cost.Payload, cost.Metadata); err != nil {
		return nil, err
	}
	owned := make(capturepolicy.FilterSelectionProof, len(proof))
	for id, token := range proof {
		owned[strings.Clone(id)] = token
	}
	return owned, nil
}

func envelopeForTapPacket(info capture.PacketInfo) *pipeline.PacketEnvelope {
	return envelopeForObservedVoIPPacket(info)
}
