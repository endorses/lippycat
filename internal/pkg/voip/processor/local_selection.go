package processor

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// LocalSIPAllowed checks only the command's immutable local restriction. It
// never grants managed selection or endpoint authority. Existing qualification
// belongs to the exact bounded native call state and expires with that state.
func (p *Processor) LocalSIPAllowed(event sharedsip.Event, envelope *pipeline.PacketEnvelope) bool {
	if !p.config.LocalSIPSelector.Configured() {
		return true
	}
	p.cleanupExpiredCalls()
	scope, err := p.correlationKey(envelope)
	if err != nil {
		return false
	}
	p.mu.RLock()
	state := p.calls[p.callKey(event.CallID, scope)]
	qualified := p.localCallCurrentLocked(p.callKey(event.CallID, scope), state) && state.localSIPQualified
	compatible := state == nil || state.matchesLocalDialog(event)
	p.mu.RUnlock()
	return p.config.LocalSIPSelector.MatchHeaders(event.Headers) || compatible && qualified
}

func (p *Processor) locallyQualifiedKey(key string) bool {
	if !p.config.LocalSIPSelector.Configured() {
		return true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	state := p.calls[key]
	return p.localCallCurrentLocked(key, state) && state.localSIPQualified
}

func compatibleLocalDialog(metadata *CallMetadata, event sharedsip.Event) bool {
	if metadata == nil {
		return false
	}
	if metadata.FromTag == "" {
		return event.FromTag == ""
	}
	if event.FromTag == metadata.FromTag {
		return metadata.ToTag == "" || event.ToTag == "" || event.ToTag == metadata.ToTag
	}
	return metadata.ToTag != "" && event.FromTag == metadata.ToTag && event.ToTag == metadata.FromTag
}

// ObserveQualifiedLocalSIP records local dialog evidence after real managed or
// processor-granted permission; it creates no synthetic selecting IDs.
func (p *Processor) ObserveQualifiedLocalSIP(event sharedsip.Event, envelope *pipeline.PacketEnvelope, permitted bool, retained ...*sipretention.Lease) bool {
	if !permitted || !p.LocalSIPAllowed(event, envelope) {
		return false
	}
	// Qualification-only observation must not publish local SDP endpoints or
	// metadata-observer media grants from an independent signalling-all permission.
	event.SDP = nil
	var inputLease *sipretention.Lease
	if len(retained) > 0 {
		inputLease = retained[0]
	}
	analysis := p.sipFlow.Analyze(sipflow.Message{Event: &event, Retention: inputLease, Envelope: envelope, FilterConfigured: true, DirectMatch: true,
		Validate: func(e sharedsip.Event) error {
			if !p.LocalSIPAllowed(e, envelope) {
				return fmt.Errorf("SIP message lacks mandatory local qualification")
			}
			return validateCallID(e.CallID)
		}})
	defer analysis.Discard()
	if attachment, ok := analysis.Attachment.(processorSIPAttachment); ok && attachment.afterProcess != nil {
		attachment.afterProcess()
	}
	return analysis.Stage.Outcome == pipeline.OutcomeAccepted
}

// LocalDialogQualified compares remote tags against captured local dialog
// evidence, never converting remote authority into a native lifetime.
func (p *Processor) LocalDialogQualified(envelope *pipeline.PacketEnvelope, callID, fromTag, toTag string) bool {
	if !p.config.LocalSIPSelector.Configured() {
		return true
	}
	if fromTag == "" {
		return false
	}
	p.cleanupExpiredCalls()
	scope, err := p.correlationKey(envelope)
	if err != nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	state := p.calls[p.callKey(callID, scope)]
	if !p.localCallCurrentLocked(p.callKey(callID, scope), state) || !state.localSIPQualified {
		return false
	}
	if state.dialog.Known() {
		message := nativeDialogMessage(sharedsip.Event{FromTag: fromTag, ToTag: toTag})
		return state.dialog.HasActiveDialog(message) || state.completion != nil && state.completion.continuation != continueWithInvite &&
			!state.completionExpired(p.config.ObservationClock) && state.dialog.HasDialog(message)
	}
	return state.metadata != nil && state.metadata.FromTag == fromTag && state.metadata.ToTag == toTag
}
func (p *Processor) localSelectionEnvelope(info capture.PacketInfo) *pipeline.PacketEnvelope {
	kind := pipeline.SourceLiveCapture
	if capture.ExpiryClockDomain(info) == clockdomain.Replay {
		kind = pipeline.SourcePCAPReplay
	}
	envelope := captureadapter.FromPacketInfo(info, kind)
	envelope.Source.NativeCallDomain = p.fileCorrelationDomain
	envelope.Source.NativeCallDomainKnown = p.fileCorrelationDomainKnown
	return envelope
}
func (a *SourceAdapter) localSelectionChild(info capture.PacketInfo) *SourceAdapter {
	if a == nil {
		return nil
	}
	if a.scoped != nil {
		return a.scoped.child(info.Interface)
	}
	return a
}
func (a *SourceAdapter) LocalSIPAllowedInfo(info capture.PacketInfo, event sharedsip.Event) bool {
	child := a.localSelectionChild(info)
	return child != nil && child.proc.LocalSIPAllowed(event, child.proc.localSelectionEnvelope(info))
}
func (a *SourceAdapter) ObserveQualifiedLocalSIPInfo(info capture.PacketInfo, event sharedsip.Event, permitted bool, retained ...*sipretention.Lease) bool {
	child := a.localSelectionChild(info)
	return child != nil && child.proc.ObserveQualifiedLocalSIP(event, child.proc.localSelectionEnvelope(info), permitted, retained...)
}
func (a *SourceAdapter) LocalDialogQualifiedInfo(info capture.PacketInfo, callID, fromTag, toTag string) bool {
	child := a.localSelectionChild(info)
	return child != nil && child.proc.LocalDialogQualified(child.proc.localSelectionEnvelope(info), callID, fromTag, toTag)
}

// Caller holds p.mu. Expiry pending an asynchronous finalizer is already closed
// to new inheritance, although accepted earlier receipts remain independent.
func (p *Processor) localCallCurrentLocked(key string, state *callState) bool {
	if state == nil {
		return false
	}
	if state.localSelectionClosed {
		return false
	}
	return p.config.ObservationClock.Now().Before(state.lastUpdated.Add(p.config.CallTimeout))
}
