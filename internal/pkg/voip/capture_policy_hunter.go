//go:build hunter || all

package voip

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	mediaadaptor "github.com/endorses/lippycat/internal/pkg/voip/admission"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

type remoteSignallingReceipt struct {
	event    sharedsip.Event
	proof    RemoteCallAssociation
	required bool
}

type hunterCapturePolicy struct {
	policies       CapturePolicies
	remote         RemoteMediaResolver
	sms            *smsflow.Controller
	smsClock       *observationclock.Clock
	smsDomain      uint32
	smsDomainKnown bool
}

func (p *hunterCapturePolicy) envelope(info capture.PacketInfo) *pipeline.PacketEnvelope {
	env := envelopeForHunterPacket(info)
	env.Source.ObservationDomain, env.Source.ObservationDomainKnown = p.smsDomain, p.smsDomainKnown
	env.Source.NativeCallDomain, env.Source.NativeCallDomainKnown = p.smsDomain, p.smsDomainKnown
	return env
}

func defaultHunterCapturePolicy() *hunterCapturePolicy {
	controller, err := smsflow.New(smsflow.Config{})
	if err != nil {
		panic(err)
	}
	return &hunterCapturePolicy{policies: CapturePolicies{Signalling: SignallingMatched, Media: MediaLocal}, sms: controller}
}

func (p *hunterCapturePolicy) set(policies CapturePolicies, remote RemoteMediaResolver) error {
	policies, err := policies.Normalize()
	if err != nil {
		return err
	}
	p.policies, p.remote = policies, remote
	return nil
}

// policySIP handles non-default combinations without making export-all a local
// media selection, or leaving local media ownership in processor-selected mode.
func (p *hunterCapturePolicy) policySIP(info capture.PacketInfo, event *sharedsip.Event, payload []byte, expectedCallID string, options sharedsip.ParseOptions, filter ApplicationFilter, orchestrator *sipflow.Orchestrator, tracker *CallTracker, buffer *BufferManager, admission *mediaadaptor.Bridge, originals *TCPContributors, retained ...*sipretention.Lease) (bool, bool) {
	if p.policies == (CapturePolicies{Signalling: SignallingMatched, Media: MediaLocal}) {
		return false, false
	}
	env := p.envelope(info)
	input, cleanup, inputErr := policySIPInput(orchestrator, payload, event, env, options, retained)
	if inputErr != nil {
		orchestrator.ReportSIPRetentionError(inputErr)
		return true, false
	}
	defer cleanup()
	event = input.Event

	if event.CallID == "" || (expectedCallID != "" && event.CallID != expectedCallID) || ValidateCallIDForSecurity(event.CallID) != nil {
		return true, false
	}
	scope, scopeErr := p.correlationKey(info)
	if scopeErr != nil {
		logger.Error("Resolve hunter policy SIP file scope", "call_id", event.CallID, "error", scopeErr)
		return true, false
	}
	key := HunterCallKey(event.CallID, scope)
	direct, directIDs, proof := matchPacketWithSelectionProof(filter, info.Packet)
	if filter == nil {
		direct = containsUserInHeaders(event.Headers)
	}
	setHunterFilterProvenance(env, directIDs, nil)
	input.ExpectedCallID = expectedCallID
	input.FilterConfigured = true
	input.DirectMatch = direct
	var analysis sipflow.ProcessResult
	defer func() { analysis.Discard() }()
	var result pipeline.SIPResult
	selected := direct
	var inherited []string
	if p.policies.Media == MediaLocal {
		analysis = orchestrator.Analyze(input)
		if analysis.Stage.Outcome != pipeline.OutcomeAccepted && analysis.Stage.Outcome != pipeline.OutcomeFiltered {
			return true, false
		}
		result = analysis.SIP
		selected = analysis.Stage.Outcome == pipeline.OutcomeAccepted
		if selected {
			if call := tracker.GetOrCreateCallScopedAt(event.CallID, scope, info.LinkType, event.Timestamp); call != nil {
				call.SetCallInfoStateAt(event.Method, event.Timestamp)
			}
			if len(result.SDP) > 0 {
				tracker.ExtractPortFromSDP(string(result.SDP), key)
			}
			if admission != nil {
				if err := admission.Selected(result); err != nil {
					logger.Debug("Hunter admission publication incomplete", "error", err)
				}
			}
			if buffer != nil {
				if direct {
					buffer.StoreMatchedSelection(key, directIDs, proof)
				}
				inherited = buffer.MatchedFilterIDs(key)
				if !analysis.Terminal {
					buffer.MarkCallMatched(key, &CallMetadata{CallID: event.CallID, CorrelationKey: scope, From: result.From, To: result.To, FromTag: result.FromTag, ToTag: result.ToTag, Method: result.Method, CSeqMethod: result.CSeqMethod, CSeqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch, SDPBody: string(result.SDP), MediaPorts: sharedsip.MediaPorts(result.SDP)}, info.Interface, info.LinkType)
				}
			}
		}
	} else {
		analysis = orchestrator.Prepare(input)
		if analysis.Stage.Outcome != pipeline.OutcomeAccepted {
			return true, false
		}
		result = analysis.SIP
		if p.remote != nil {
			if association, ok := p.remote.ResolveSignalling(*event, info.Packet, info.Interface); ok && association.CallID == event.CallID {
				selected = true
				inherited = association.InheritedFilterIDs
				analysis.Attachment = remoteSignallingReceipt{event: *event, proof: association, required: !direct && p.policies.Signalling == SignallingMatched}
			}
		}
	}
	if p.policies.Signalling == SignallingMatched && !selected {
		return true, false
	}
	// None still dispatches locally selected terminal results through the muted
	// sink so the existing completion lifecycle clears sticky selection normally.
	if p.policies.Signalling == SignallingNone && (p.policies.Media != MediaLocal || !selected) {
		return true, false
	}
	if analysis.Stage.Outcome == pipeline.OutcomeFiltered {
		analysis.Discard()
		analysis = orchestrator.Prepare(input)
		if analysis.Stage.Outcome != pipeline.OutcomeAccepted {
			return true, false
		}
		result = analysis.SIP
	}
	setHunterFilterProvenance(env, directIDs, inherited)
	freezeHunterLocalSelection(env, buffer, key, proof)
	if receipt, ok := analysis.Attachment.(remoteSignallingReceipt); ok {
		freezeRemoteSignalling(env, receipt)
	}
	analysis.SIP = result
	if result.Method == "MESSAGE" || result.CSeqMethod == "MESSAGE" {
		freezeSMSSelection(env, filter, buffer, info.Packet, key, direct, proof, p.policies.Signalling == SignallingAll)
	}
	p.attachTCPOriginals(&analysis, originals, direct, proof)
	analysis.Stage = pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	analysis = orchestrator.Dispatch(analysis)
	return true, p.policies.Signalling != SignallingNone && analysis.Stage.Outcome == pipeline.OutcomeAccepted
}

func (p *hunterCapturePolicy) attachTCPOriginals(analysis *sipflow.ProcessResult, originals *TCPContributors, direct bool, proof capturepolicy.FilterSelectionProof) {
	if originals == nil || !direct || len(proof) == 0 || p.policies.Media != MediaLocal || p.policies.Signalling == SignallingNone {
		return
	}
	if p.sms.Enabled() && (analysis.SIP.SMS != nil || analysis.SIP.Method == "MESSAGE" || analysis.SIP.CSeqMethod == "MESSAGE") {
		return // Multipart processing can defer or transform the logical message.
	}
	packet := analysis.SIP.Packet
	if packet == nil || packet.Source.ObservationScope.CaptureEpoch() == "" || len(originals.Records()) > packetwire.MaxOfflineTCPOriginalRecords {
		return // Unsupported group layouts keep ordinary synthesized SIP.
	}
	if originals.LiveCaptureGeneration() != 0 {
		analysis.Attachment = hunterLiveTCPAttachment{originals: originals}
	} else {
		analysis.Attachment = originals
	}
}

func (p *hunterCapturePolicy) correlationKey(info capture.PacketInfo) (string, error) {
	return p.sourceCorrelationKey(p.envelope(info).Source)
}
func (p *hunterCapturePolicy) sourceCorrelationKey(source pipeline.SourceProvenance) (string, error) {
	if source.Kind == pipeline.SourceLiveCapture {
		source.NativeCallDomain, source.NativeCallDomainKnown = p.smsDomain, p.smsDomainKnown
	}
	return HunterCorrelationKey(source)
}
