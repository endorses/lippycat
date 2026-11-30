package processor

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

type processorSelectionStore struct{ processor *Processor }

// RetainCallSelection snapshots the original local call before the parser
// observes this message. A later predicate or reused Call-ID cannot select it.
func (p *Processor) RetainCallSelection(key string, lease *sipretention.Lease) (callregistry.Lifetime, capturepolicy.FilterSelectionProof, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	state := p.calls[key]
	if !p.localCallCurrentLocked(key, state) {
		return callregistry.Lifetime{}, nil, nil
	}
	proof, err := capturepolicy.RetainFilterSelectionProof(lease, state.selectionProof)
	return state.info.Lifetime, proof, err
}

func (s processorSelectionStore) Selected(callID string) bool {
	s.processor.cleanupExpiredCalls()
	s.processor.mu.RLock()
	defer s.processor.mu.RUnlock()
	state, selected := s.processor.calls[callID]
	if selected {
		if matcher, ok := s.processor.appFilter.(capturepolicy.SelectionProofMatcher); ok {
			selected, _ = matcher.CurrentSelection(state.selectionProof)
		}
	}
	return selected
}

// Observe creates the call immediately after selection, so no separate marker
// is needed and the processor's bounded registry remains the source of truth.
func (processorSelectionStore) MarkSelected(string) {}
func (processorSelectionStore) Forget(string)       {}

type processorNoCompletion struct{}

func (processorNoCompletion) Completes(sharedsip.Event) bool { return false }

type processorSIPAttachment struct {
	lifetime   callregistry.Lifetime
	metadata   *CallMetadata
	pbMetadata *data.PacketMetadata
}

type processorSIPRegistry struct{ processor *Processor }

func (r processorSIPRegistry) Observe(result pipeline.SIPResult) (sipflow.RegistryObservation, error) {
	return r.observe(result, sipflow.RegistryLeases{})
}

func (r processorSIPRegistry) ObserveRetained(result pipeline.SIPResult, leases sipflow.RegistryLeases) (sipflow.RegistryObservation, error) {
	return r.observe(result, leases)
}

func (r processorSIPRegistry) observe(result pipeline.SIPResult, leases sipflow.RegistryLeases) (sipflow.RegistryObservation, error) {
	p := r.processor
	scope, scopeErr := p.correlationKey(result.Packet)
	if scopeErr != nil {
		return sipflow.RegistryObservation{}, scopeErr
	}
	key := p.callKey(result.CallID, scope)
	if !p.LocalSIPAllowed(sharedsip.Event{CallID: result.CallID, Headers: result.Headers, FromTag: result.FromTag, ToTag: result.ToTag}, result.Packet) {
		return sipflow.RegistryObservation{}, fmt.Errorf("SIP message lacks mandatory local qualification")
	}
	p.cleanupExpiredCalls()
	var stateLease *sipretention.Lease
	if leases.State != nil {
		var err error
		stateLease, err = leases.State.Retain()
		if err != nil {
			return sipflow.RegistryObservation{}, err
		}
		defer func() { stateLease.Release() }()
	}
	if err := validateCallID(result.CallID); err != nil {
		return sipflow.RegistryObservation{}, fmt.Errorf("validate Call-ID: %w", err)
	}

	// A direct local positive survives an incompatible dialog sharing the visible
	// ID, but must not replace that dialog's native state or media ownership.
	p.mu.RLock()
	old := p.calls[key]
	incompatible := old != nil && (!p.localCallCurrentLocked(key, old) || !compatibleLocalDialog(old.metadata, sharedsip.Event{FromTag: result.FromTag, ToTag: result.ToTag}))
	p.mu.RUnlock()
	directLocal := p.config.LocalSIPSelector.MatchHeaders(result.Headers)
	if p.config.LocalSIPSelector.Configured() && incompatible && directLocal {
		metadata := callMetadataFromResult(result)
		return sipflow.RegistryObservation{Stateless: true, Attachment: processorSIPAttachment{metadata: metadata, pbMetadata: protobufMetadataFromResult(result, metadata)}}, nil
	}
	metadata := callMetadataFromResult(result)
	if leases.State != nil {
		detachCallMetadata(metadata)
	}
	// Native replay supplies physical zero explicitly; legacy callers without
	// timestamp evidence retain their historical current-time display fallback.
	var physical []time.Time
	if !result.Timestamp.IsZero() || result.Packet != nil && result.Packet.Source.Kind == pipeline.SourcePCAPReplay {
		physical = []time.Time{result.Timestamp}
	}
	var observedState *callState
	if p.config.LocalSIPSelector.Configured() && !directLocal {
		observedState = old
		if observedState == nil {
			return sipflow.RegistryObservation{}, fmt.Errorf("local SIP qualification retired")
		}
	} else {
		var createErr error
		observedState, createErr = p.getOrCreateScopedCallChecked(metadata.CallID, scope, physical...)
		if createErr != nil {
			return sipflow.RegistryObservation{}, createErr
		}
	}
	// Serialize the entire observation against expiry/finalization and reuse.
	p.eventMu.Lock()
	defer p.eventMu.Unlock()
	p.mu.RLock()
	sameLifetime := p.calls[key] == observedState
	statelessDirect := p.config.LocalSIPSelector.Configured() && directLocal && (!sameLifetime || !p.localCallCurrentLocked(key, observedState) || observedState.metadata != nil && !compatibleLocalDialog(observedState.metadata, sharedsip.Event{FromTag: result.FromTag, ToTag: result.ToTag}))
	localCurrent := !p.config.LocalSIPSelector.Configured() || directLocal || p.localCallCurrentLocked(key, observedState) && observedState.localSIPQualified && compatibleLocalDialog(observedState.metadata, sharedsip.Event{FromTag: result.FromTag, ToTag: result.ToTag})
	p.mu.RUnlock()
	if statelessDirect {
		return sipflow.RegistryObservation{Stateless: true, Attachment: processorSIPAttachment{metadata: metadata, pbMetadata: protobufMetadataFromResult(result, metadata)}}, nil
	}
	if !sameLifetime || !localCurrent {
		return sipflow.RegistryObservation{}, fmt.Errorf("call lifetime retired before SIP observation")
	}
	call, exists := p.registry.Call(key)
	if !exists {
		return sipflow.RegistryObservation{}, fmt.Errorf("call retired before SIP observation")
	}
	p.mu.Lock()
	observedState.localSIPQualified = p.config.LocalSIPSelector.Configured()
	p.mu.Unlock()
	p.updateCallStateOwned(key, metadata.Method, metadata, stateLease, physical...)
	stateLease = nil
	if len(result.SDP) > 0 && !p.config.DeferSDPAssociations {
		for _, port := range p.parseSDPEndpointKeys(string(result.SDP)) {
			p.registry.TryAssociateEndpointForLifetime(key, call.Lifetime, p.endpointKey(port, scope))
		}
	}
	return sipflow.RegistryObservation{Attachment: processorSIPAttachment{
		lifetime: call.Lifetime, metadata: metadata, pbMetadata: protobufMetadataFromResult(result, metadata),
	}}, nil
}

func (r processorSIPRegistry) Complete(callID string, _ time.Time) ([]pipeline.CallLifecycleObservation, error) {
	r.processor.CompleteCall(callID)
	return []pipeline.CallLifecycleObservation{{State: pipeline.CallLifecycleCompleted}}, nil
}

func callMetadataFromResult(result pipeline.SIPResult) *CallMetadata {
	metadata := &CallMetadata{
		CallID: result.CallID, From: result.From, To: result.To, FromTag: result.FromTag, ToTag: result.ToTag,
		PAssertedIdentity: result.PAssertedIdentity, Method: result.Method, CSeqMethod: result.CSeqMethod,
		CSeqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch,
		MediaPorts:   sharedsip.MediaPorts(result.SDP),
		ResponseCode: uint32(result.ResponseCode), SDPBody: string(result.SDP), ContentType: result.ContentType,
	}
	if result.Method == "MESSAGE" && len(result.Body) != 0 {
		metadata.Body = extractMessageBody(string(result.Body))
	}
	if pani := result.Headers["p-access-network-info"]; pani != "" {
		metadata.AccessType, metadata.BSSID, metadata.CellID, metadata.LocalIP, metadata.AccessParams = parseAccessNetworkInfo(pani)
	}
	if pvni := result.Headers["p-visited-network-id"]; pvni != "" {
		metadata.VisitedNetworkID = parseVisitedNetworkID(pvni)
	}
	return metadata
}

func protobufMetadataFromResult(result pipeline.SIPResult, metadata *CallMetadata) *data.PacketMetadata {
	pb := &data.PacketMetadata{Sip: &data.SIPMetadata{
		CallId: result.CallID, FromUser: result.FromUser, ToUser: result.ToUser, FromTag: result.FromTag,
		ToTag: result.ToTag, FromUri: result.FromURI, ToUri: result.ToURI, Method: result.Method,
		CseqMethod: result.CSeqMethod, ResponseCode: uint32(result.ResponseCode),
		CseqNumber: result.CSeqNumber, ViaBranch: result.ViaBranch,
		MediaPorts:        sharedsip.MediaPorts(result.SDP),
		Sms:               grpcadapter.ToProtoSMS(result.SMS),
		PAssertedIdentity: result.PAssertedIdentity, VisitedNetworkId: metadata.VisitedNetworkID,
	}}
	if metadata.AccessType != "" {
		pb.Sip.AccessNetworkInfo = &data.AccessNetworkInfo{
			AccessType: metadata.AccessType, Bssid: metadata.BSSID, CellId: metadata.CellID,
			LocalIp: metadata.LocalIP, Parameters: metadata.AccessParams,
		}
	}
	return pb
}

func newProcessorSIPFlow(p *Processor) *sipflow.Orchestrator {
	flow, err := sipflow.New(sipflow.Config{
		DeferSelectionUntilRegistry: p.config.LocalSIPSelector.Configured(),
		SelectionPolicy:             p.selectionPolicy, SelectionKey: p.selectionKey, SelectionStore: processorSelectionStore{processor: p},
		Registry: processorSIPRegistry{processor: p}, Completion: processorNoCompletion{},
		SIPRetention: p.config.SIPRetention, OnSIPRetentionError: p.config.OnSIPRetentionError,
	})
	if err != nil {
		panic(err)
	}
	if err := flow.Start(context.Background()); err != nil {
		panic(err)
	}
	return flow
}

// RetentionPlan bounds temporary parsing descriptors as well as independently
// owned persistent metadata before any registry mutation or clone occurs.
func (r processorSIPRegistry) RetentionPlan(result pipeline.SIPResult) (sipflow.RegistryRetention, error) {
	var text uint64
	scope, scopeErr := r.processor.correlationKey(result.Packet)
	if scopeErr != nil {
		return sipflow.RegistryRetention{}, scopeErr
	}
	text += uint64(len(scope))
	for _, value := range []string{result.CallID, result.Method, result.CSeqMethod, result.ViaBranch, result.From, result.To, result.FromTag, result.ToTag, result.PAssertedIdentity, result.ContentType, result.Headers["p-access-network-info"], result.Headers["p-visited-network-id"]} {
		text += uint64(len(value))
	}
	text += uint64(len(result.Body)) + uint64(len(result.SDP))
	// Each delimiter can create a split descriptor, map entry and lower-case
	// key. Four string extents cover parsing workspace plus detached values.
	state := sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(callState{})) + uint64(unsafe.Sizeof(callregistry.Call{})) + uint64(unsafe.Sizeof(CallMetadata{})) + 4*text + text*4*uint64(unsafe.Sizeof("")) + 128}
	attachment := sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(processorSIPAttachment{})) + uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(data.SIPMetadata{})) + uint64(unsafe.Sizeof(data.AccessNetworkInfo{})) + 128 + uint64(len(result.SDP))*4*uint64(unsafe.Sizeof(""))}
	if message := result.SMS; message != nil {
		attachment.Payload = uint64(64 + 2*len(message.Header) + len(message.Assembly.Received)*5 + len(message.Assembly.Missing)*5)
		attachment.Metadata += uint64(unsafe.Sizeof(*message)) + uint64(unsafe.Sizeof(data.SMSMetadata{})) + uint64(unsafe.Sizeof(data.SMSMetadata_Assembly{})) + uint64(unsafe.Sizeof(data.SMSMetadata_Concatenation{})) + 64 + 3*uint64(len(message.From)+len(message.To))
	}
	return sipflow.RegistryRetention{Attachment: attachment, State: state}, nil
}

func detachCallMetadata(metadata *CallMetadata) {
	for _, value := range []*string{&metadata.CallID, &metadata.From, &metadata.To, &metadata.FromTag, &metadata.ToTag, &metadata.PAssertedIdentity, &metadata.Method, &metadata.CSeqMethod, &metadata.ViaBranch, &metadata.SDPBody, &metadata.ContentType, &metadata.Body, &metadata.AccessType, &metadata.BSSID, &metadata.CellID, &metadata.LocalIP, &metadata.VisitedNetworkID} {
		*value = strings.Clone(*value)
	}
	if metadata.AccessParams != nil {
		detached := make(map[string]string, len(metadata.AccessParams))
		for key, value := range metadata.AccessParams {
			detached[strings.Clone(key)] = strings.Clone(value)
		}
		metadata.AccessParams = detached
	}
}

// PlanReassembledSIPRetention exposes the same preallocation contract used by
// UDP processing to a local TCP producer, without parsing or selecting again.
func (p *Processor) PlanReassembledSIPRetention(result pipeline.SIPResult) (sipflow.RegistryRetention, error) {
	return (processorSIPRegistry{processor: p}).RetentionPlan(result)
}

func (p *Processor) ProcessReassembledSIPResultRetained(result pipeline.SIPResult, leases sipflow.RegistryLeases) (*data.PacketMetadata, callregistry.Lifetime, error) {
	p.cleanupExpiredCalls()
	var proof capturepolicy.FilterSelectionProof
	directPermission := p.appFilter == nil
	if matcher, ok := p.appFilter.(capturepolicy.SelectionProofMatcher); ok && result.Packet != nil {
		direct, _, captured := matcher.MatchPacketWithSelectionProof(result.Packet.Packet())
		directPermission = direct
		key, keyErr := p.selectionKey(result)
		if keyErr != nil {
			return nil, callregistry.Lifetime{}, keyErr
		}
		if !direct && !(processorSelectionStore{processor: p}).Selected(key) {
			return nil, callregistry.Lifetime{}, fmt.Errorf("reassembled SIP selection is no longer current")
		}
		if direct {
			proof = captured
		}
	}
	if p.appFilter != nil {
		if _, ok := p.appFilter.(capturepolicy.SelectionProofMatcher); !ok && result.Packet != nil {
			directPermission = p.appFilter.MatchPacket(result.Packet.Packet())
		}
	}

	observation, err := (processorSIPRegistry{processor: p}).ObserveRetained(result, leases)
	if err != nil {
		return nil, callregistry.Lifetime{}, err
	}
	if observation.Stateless && !directPermission {
		return nil, callregistry.Lifetime{}, fmt.Errorf("stateless SIP requires direct current selection")
	}

	attachment, ok := observation.Attachment.(processorSIPAttachment)
	if !ok {
		return nil, callregistry.Lifetime{}, fmt.Errorf("invalid retained processor SIP attachment")
	}
	if proof != nil && attachment.lifetime != (callregistry.Lifetime{}) {
		p.mu.Lock()
		key, _ := p.selectionKey(result)
		if state := p.calls[key]; state != nil {
			current, ok := p.registry.Call(key)
			if ok && current.Lifetime == attachment.lifetime {
				state.selectionProof = capturepolicy.MergeCurrentProofs(p.appFilter.(capturepolicy.SelectionProofMatcher), state.selectionProof, proof)
			}
		}
		p.mu.Unlock()
	}
	return attachment.pbMetadata, attachment.lifetime, nil
}

func (processorSelectionStore) SelectionRetentionCost(string) (sipflow.RetentionCost, error) {
	return sipflow.RetentionCost{}, nil
}
func (processorSelectionStore) MarkSelectedRetained(string, *sipretention.Lease) error { return nil }

// SIPSelectionStore exposes the native bounded call selection owner to an
// in-process TCP orchestrator using the identical private scoped key. It never
// creates a second sticky map or reconstructs proof after registry observation.
func (p *Processor) SIPSelectionStore() sipflow.SelectionStore {
	return processorSelectionStore{processor: p}
}
