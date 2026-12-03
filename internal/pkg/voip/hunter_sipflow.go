//go:build hunter || all

package voip

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const hunterSIPSinkName = "hunter-grpc"

var errMissingSIPPacket = errors.New("hunter SIP sink received no packet")

type hunterSelectionStore struct {
	mu       sync.RWMutex
	selected map[string]struct{}
	leases   map[string]*sipretention.Lease
	current  func(string) bool
}

type hunterSelectionPolicy struct {
	mu     sync.RWMutex
	policy callregistry.SelectionPolicy
}

func newHunterSelectionPolicy() *hunterSelectionPolicy {
	return &hunterSelectionPolicy{policy: callregistry.StickySelectionPolicy{}}
}

func (p *hunterSelectionPolicy) Select(input callregistry.SelectionInput) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.policy.Select(input)
}

func (p *hunterSelectionPolicy) set(policy callregistry.SelectionPolicy) {
	if policy == nil {
		return
	}
	p.mu.Lock()
	p.policy = policy
	p.mu.Unlock()
}

func newHunterSelectionStore() *hunterSelectionStore {
	return &hunterSelectionStore{selected: make(map[string]struct{})}
}

func (s *hunterSelectionStore) Selected(callID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.selected[callID]
	return ok && (s.current == nil || s.current(callID))
}

func (s *hunterSelectionStore) MarkSelected(callID string) {
	s.mu.Lock()
	if _, exists := s.selected[callID]; !exists {
		s.selected[strings.Clone(callID)] = struct{}{}
	}
	s.mu.Unlock()
}

func (s *hunterSelectionStore) SelectionRetentionCost(callID string) (sipflow.RetentionCost, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.selected[callID]; exists {
		return sipflow.RetentionCost{}, nil
	}
	return sipflow.RetentionCost{Metadata: uint64(len(callID)) + uint64(2*unsafe.Sizeof("")+unsafe.Sizeof((*sipretention.Lease)(nil)))}, nil
}

func (s *hunterSelectionStore) MarkSelectedRetained(callID string, lease *sipretention.Lease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.selected[callID]; exists {
		return nil
	}
	if lease == nil {
		return sipflow.ErrRetainedInput
	}
	retained, err := lease.Retain()
	if err != nil {
		return err
	}
	_, metadata := retained.Costs()
	if metadata < uint64(len(callID))+uint64(2*unsafe.Sizeof("")+unsafe.Sizeof((*sipretention.Lease)(nil))) {
		retained.Release()
		return sipflow.ErrRetainedInput
	}
	ownedID := strings.Clone(callID)
	if s.leases == nil {
		s.leases = make(map[string]*sipretention.Lease)
	}
	s.selected[ownedID] = struct{}{}
	s.leases[ownedID] = retained
	return nil
}

func (s *hunterSelectionStore) Forget(callID string) {
	s.mu.Lock()
	delete(s.selected, callID)
	s.leases[callID].Release()
	delete(s.leases, callID)
	s.mu.Unlock()
}

func (s *hunterSelectionStore) CloseSelectionRetention() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lease := range s.leases {
		lease.Release()
	}
	clear(s.selected)
	clear(s.leases)
}

type hunterForwardSink struct {
	forwarder     PacketForwarder
	capturePolicy *hunterCapturePolicy
}

// A production packet producer supplies independent, value-only checks for
// contributor lifetimes. Parser closures cannot survive asynchronous custody.
type hunterMultipartSMSProofProvider interface {
	CheckMultipartSMSOutput() bool
	BeginMultipartSMSCheck() func() bool
	FreezeMultipartSMSProof(*pipeline.PacketEnvelope, bool, *sipretention.Owner) (func() bool, *sipretention.Lease, error)
}

// hunterTCPOriginalForwarder consumes both releases. Selection lives through
// batch sealing and original frames live through transport queue retirement.
type hunterTCPOriginalForwarder interface {
	ForwardPacketInfoWithTCPOriginalsContext(context.Context, capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool, func() bool, *pipeline.LocalSelectionProof, func(), func()) error
}

type hunterLiveTCPOriginalForwarder interface {
	ForwardLiveTCPOriginals(capture.PacketInfo, *data.PacketMetadata, packetview.LiveTCPProvenance, []string, []string, []byte, func() bool, func() bool, *pipeline.LocalSelectionProof, func()) error
}

type hunterLiveTCPAttachment struct{ originals *TCPContributors }

// The SIP worker must receive its own lease. A live assembler callback returns
// before the asynchronously queued SIP result reaches the forwarding sink.
func (a hunterLiveTCPAttachment) RetainForSIPSink() (any, func(), error) {
	held, err := a.originals.Retain()
	if err != nil {
		return nil, nil, err
	}
	return hunterLiveTCPAttachment{originals: held}, held.Release, nil
}

// hunterDialogCompletionPolicy retains sticky selection after a BYE/CANCEL
// request so the corresponding final response is still forwarded. The generic
// sipflow policy also completes on the request, which is appropriate for sinks
// that do not need to observe the response but not for a forwarding hunter.
type hunterDialogCompletionPolicy struct{}

func (hunterDialogCompletionPolicy) Completes(event sharedsip.Event) bool {
	return event.ResponseCode >= 200 && (event.CSeqMethod == "BYE" || event.CSeqMethod == "CANCEL")
}

func (s hunterForwardSink) HandleSIP(ctx context.Context, input sipflow.SinkInput) pipeline.Result {
	if s.capturePolicy == nil || s.capturePolicy.sms == nil || s.capturePolicy.policies.Signalling == SignallingNone ||
		(input.Result.SMS == nil && input.Result.Method != "MESSAGE" && input.Result.CSeqMethod != "MESSAGE") {
		return s.deliverSIP(ctx, input, nil)
	}
	retained, retainErr := input.Retention.Retain()
	if retainErr != nil {
		return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: retainErr}
	}
	provider, hasProvider := s.forwarder.(hunterMultipartSMSProofProvider)
	checkMultipart := hasProvider && s.capturePolicy.sms.Enabled() && s.capturePolicy.policies.Media == MediaLocal && provider.CheckMultipartSMSOutput()
	entryBytes := uint64(unsafe.Sizeof(smsflow.Entry{})) + uint64(unsafe.Sizeof(sipflow.SinkInput{})) + uint64(unsafe.Sizeof(sync.Once{})) + 128
	if checkMultipart {
		entryBytes += uint64(unsafe.Sizeof(smsflow.MultipartOutput{})) + uint64(unsafe.Sizeof(provider)) + uint64(unsafe.Sizeof((*smsflow.MultipartGroup)(nil)))
	}
	entryLease, reserveErr := input.Retention.Owner().TryReserve(0, entryBytes)
	if reserveErr != nil {
		retained.Release()
		return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: reserveErr}
	}
	var releaseOnce sync.Once
	var group *smsflow.MultipartGroup
	release := func() {
		releaseOnce.Do(func() {
			if group != nil {
				group.Release()
			}
			retained.Release()
			entryLease.Release()
		})
	}

	current := func() bool {
		env := input.Result.Packet
		if env == nil {
			return false
		}
		if s.capturePolicy.sms.Enabled() && input.Result.SMS != nil && input.Result.Headers != nil {
			if packet := env.Packet(); packet != nil && packet.TransportLayer() != nil &&
				smsflow.HasTrailingPayload(packet.TransportLayer().LayerPayload(), len(input.Result.Body)) {
				return false
			}
		}
		if guarded, ok := s.forwarder.(PacketForwarderWithObservedCaptureBoundary); ok {
			if !guarded.WithObservedCaptureBoundary(env.Source.CapturePolicyGeneration, func() bool { return true }) {
				return false
			}
		}
		if env.CurrentCaptureAssociation != nil && !env.CurrentCaptureAssociation() {
			return false
		}
		if env.CurrentCaptureSelection != nil && !env.CurrentCaptureSelection() {
			return false
		}
		if receipt, ok := input.Attachment.(remoteSignallingReceipt); ok && receipt.required {
			if s.capturePolicy.remote == nil {
				return false
			}
			association, valid := receipt.proof.ResolveCurrent(s.capturePolicy.remote, &receipt.event, captureadapter.ToPacketInfo(env).Packet, env.Source.InterfaceName)
			return valid && receipt.proof.SameSelection(association)
		}
		return true
	}
	size := len(input.Result.Body)
	if input.Result.Packet != nil {
		size += len(input.Result.Packet.Data)
	}
	var retentionTime time.Time
	retentionTimeKnown := false
	if clock := s.capturePolicy.smsClock; clock != nil {
		retentionTime, retentionTimeKnown = clock.Now(), true
		if clock.Replay() && input.Result.Packet != nil && input.Result.Packet.Source.ObservationTimeKnown {
			retentionTime = input.Result.Packet.Source.ObservationTime
		}
	}
	entry := smsflow.Entry{RetentionTime: retentionTime, RetentionTimeKnown: retentionTimeKnown, Result: input.Result, Size: size, Current: current, Discard: release}
	if checkMultipart {
		entry.MultipartOutput = &smsflow.MultipartOutput{
			BeginCheck: provider.BeginMultipartSMSCheck,
			Proof: func() (func() bool, *sipretention.Lease, error) {
				return provider.FreezeMultipartSMSProof(input.Result.Packet, s.capturePolicy.policies.Signalling == SignallingAll, input.Retention.Owner())
			},
			Bind: func(owned *smsflow.MultipartGroup) { group = owned },
		}
	}
	publish := func(publicationCtx context.Context, result pipeline.SIPResult) error {
		defer release()
		publication := input
		publication.Result, publication.Retention = result, retained
		out := s.deliverSIP(publicationCtx, publication, group)
		return out.Err
	}
	var err error
	if finiteSIPPublication(ctx) {
		entry.DeliverContext = publish
		_, err = s.capturePolicy.sms.ProcessDetached(ctx, entry)
	} else {
		entry.Deliver = func(result pipeline.SIPResult) error { return publish(ctx, result) }
		_, err = s.capturePolicy.sms.Process(entry)
	}
	if err != nil {
		return pipeline.Result{Outcome: pipeline.OutcomeRetryableFailure, Err: err}
	}
	return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
}

func (s hunterForwardSink) deliverSIP(ctx context.Context, input sipflow.SinkInput, group *smsflow.MultipartGroup) pipeline.Result {
	if s.capturePolicy != nil && s.capturePolicy.policies.Signalling == SignallingNone {
		return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
	}
	if err := ctx.Err(); err != nil {
		return pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown, Err: err}
	}
	env := input.Result.Packet
	if env == nil {
		return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: errMissingSIPPacket}
	}
	info := captureadapter.ToPacketInfo(env)
	packet := info.Packet
	if packet == nil {
		return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: errMissingSIPPacket}
	}
	receipt, hasReceipt := input.Attachment.(remoteSignallingReceipt)
	if hasReceipt {
		var association RemoteCallAssociation
		current := false
		if s.capturePolicy != nil && s.capturePolicy.remote != nil {
			association, current = receipt.proof.ResolveCurrent(s.capturePolicy.remote, &receipt.event, packet, env.Source.InterfaceName)
		}
		if !current || association.CallID != input.Result.CallID || !receipt.proof.SameSelection(association) {
			if receipt.required {
				return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
			}
			association.InheritedFilterIDs = nil
		}
		setHunterFilterProvenance(env, env.DirectMatchedFilterIDs, association.InheritedFilterIDs)
	}
	metadataLease, reserveErr := reserveSIPMetadata(input.Retention.Owner(), input.Result)
	if reserveErr != nil {
		return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: reserveErr}
	}
	defer metadataLease.Release()
	metadata := &data.PacketMetadata{Sip: &data.SIPMetadata{
		CallId: input.Result.CallID, FromUser: input.Result.FromUser, ToUser: input.Result.ToUser,
		FromTag: input.Result.FromTag, ToTag: input.Result.ToTag, FromUri: input.Result.FromURI,
		ToUri: input.Result.ToURI, Method: input.Result.Method, CseqMethod: input.Result.CSeqMethod,
		CseqNumber: input.Result.CSeqNumber, ViaBranch: input.Result.ViaBranch,
		MediaPorts:   sharedsip.MediaPorts(input.Result.SDP),
		Sms:          grpcadapter.ToProtoSMS(input.Result.SMS),
		ResponseCode: uint32(input.Result.ResponseCode), PAssertedIdentity: input.Result.PAssertedIdentity,
	}}
	selectionCurrent := env.CurrentCaptureSelection
	if hasReceipt && receipt.required {
		baseCurrent := selectionCurrent
		selectionCurrent = func() bool {
			if baseCurrent != nil && !baseCurrent() {
				return false
			}
			if s.capturePolicy == nil || s.capturePolicy.remote == nil {
				return false
			}
			current, valid := receipt.proof.ResolveCurrent(s.capturePolicy.remote, &receipt.event, packet, env.Source.InterfaceName)
			return valid && receipt.proof.SameSelection(current)
		}
	}
	if s.capturePolicy != nil && s.capturePolicy.policies.Signalling == SignallingAll {
		if provider, ok := s.forwarder.(localSignallingSelectionProvider); ok {
			if source := provider.LocalSignallingSelectionProof(); source != nil {
				if env.LocalSelection == nil {
					env.LocalSelection = &pipeline.LocalSelectionProof{}
				}
				env.LocalSelection.SourcePolicy = source.SourcePolicy
			}
		}
	}
	local := env.LocalSelection
	if group != nil {
		var outgoing pipeline.LocalSelectionProof
		if local != nil {
			outgoing = *local
		}
		outgoing.MultipartSMS = group
		local = &outgoing
	}
	var err error
	if live, ok := input.Attachment.(hunterLiveTCPAttachment); ok {
		forwarder, supported := s.forwarder.(hunterLiveTCPOriginalForwarder)
		if !supported {
			return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: errors.New("hunter forwarding cannot retain live TCP originals")}
		}
		held, holdErr := live.originals.Retain()
		if holdErr != nil {
			return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: holdErr}
		}
		provenance, ordinals, completions := held.liveWireObservation()
		info.TCPOriginals, info.TCPOriginalOrdinals = held.Records(), ordinals
		info.TCPOriginalFragmentCompletions = completions
		err = forwarder.ForwardLiveTCPOriginals(info, metadata, provenance, env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs, env.CaptureSelectionProof,
			env.CurrentCaptureAssociation, selectionCurrent, local, held.Release)
		if errors.Is(err, ErrDetachedPacketSelectionRejected) {
			return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
		}
	} else if finiteSIPPublication(ctx) {
		var release func()
		// The packet pool owns the local check's packet backing. A remote
		// receipt additionally captures the native parsed event and its proof.
		if input.Retention != nil && hasReceipt && receipt.required {
			held, err := input.Retention.Retain()
			if err != nil {
				return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: err}
			}
			release = held.Release
		}
		if originals, ok := input.Attachment.(*TCPContributors); ok {
			forwarder, supported := s.forwarder.(hunterTCPOriginalForwarder)
			if !supported {
				return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: errors.New("hunter forwarding cannot retain TCP originals")}
			}
			// The finite TCP callback waits until DrainDetached settles this
			// handoff. A new owner survives the callback and asynchronous send.
			held, holdErr := originals.Retain()
			if holdErr != nil {
				return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: holdErr}
			}
			info.TCPOriginals = held.Records()
			info.TCPOriginalOrdinals, info.TCPOriginalFragmentCompletions = held.finiteReplayObservation()
			err = forwarder.ForwardPacketInfoWithTCPOriginalsContext(ctx, info, metadata, env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs, env.CaptureSelectionProof,
				env.CurrentCaptureAssociation, selectionCurrent, local, release, held.Release)
		} else {
			err = forwardPacketInfoWithSelectionChecksContext(ctx, s.forwarder, info, metadata, env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs, env.CaptureSelectionProof, env.CurrentCaptureAssociation, selectionCurrent, local, release)
		}
		if errors.Is(err, ErrDetachedPacketSelectionRejected) {
			return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
		}
	} else {
		err = forwardPacketInfoWithSelectionChecks(s.forwarder, info, metadata, env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs, env.CaptureSelectionProof, env.CurrentCaptureAssociation, selectionCurrent, local)
	}
	if err != nil {
		return pipeline.Result{Outcome: pipeline.OutcomeRetryableFailure, Err: err}
	}
	return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
}

func newHunterSIPOrchestrator(forwarder PacketForwarder, policy callregistry.SelectionPolicy, stores ...*hunterSelectionStore) *sipflow.Orchestrator {
	return newHunterPolicySIPOrchestrator(forwarder, policy, nil, stores...)
}

func newHunterPolicySIPOrchestrator(forwarder PacketForwarder, policy callregistry.SelectionPolicy, capturePolicy *hunterCapturePolicy, stores ...*hunterSelectionStore) *sipflow.Orchestrator {
	return newHunterPolicySIPOrchestratorWithContext(context.Background(), forwarder, policy, capturePolicy, stores...)
}

func newHunterPolicySIPOrchestratorWithContext(ctx context.Context, forwarder PacketForwarder, policy callregistry.SelectionPolicy, capturePolicy *hunterCapturePolicy, stores ...*hunterSelectionStore) *sipflow.Orchestrator {
	store := newHunterSelectionStore()
	if len(stores) > 0 {
		store = stores[0]
	}
	orchestrator, err := sipflow.New(sipflow.Config{
		SelectionStore:  store,
		SelectionKey:    hunterSISelectionKey,
		SelectionPolicy: policy,
		Completion:      hunterDialogCompletionPolicy{},
	})
	if err != nil {
		panic(err) // the static hunter composition is programmer-owned
	}
	if err := orchestrator.RegisterSink(hunterSIPSinkName, hunterForwardSink{forwarder: forwarder, capturePolicy: capturePolicy}, 256); err != nil {
		panic(err)
	}
	if err := orchestrator.Start(ctx); err != nil {
		panic(err)
	}
	return orchestrator
}

func envelopeForHunterPacket(info capture.PacketInfo) *pipeline.PacketEnvelope {
	env := envelopeForObservedVoIPPacket(info)
	if env.LinkType == 0 {
		env.LinkType = layers.LinkTypeEthernet
	}
	return env
}

// freezeSMSSelection keeps content retention from borrowing a replacement
// filter's authority. Legacy non-proof filters are re-evaluated on the original
// packet; proof-aware matchers validate the original selected definitions.
func freezeSMSSelection(env *pipeline.PacketEnvelope, filter ApplicationFilter, buffer *BufferManager, packet gopacket.Packet, callID string, direct bool, proof capturepolicy.FilterSelectionProof, all bool) {
	proof = capturepolicy.MergeProofs(nil, proof)
	freezeHunterLocalSelection(env, buffer, callID, proof)
	if all {
		env.CurrentCaptureSelection = func() bool { return true }
		return
	}
	if filter == nil {
		env.CurrentCaptureSelection = func() bool {
			if packet == nil || packet.TransportLayer() == nil {
				return false
			}
			event, err := sharedsip.Parse(packet.TransportLayer().LayerPayload(), sharedsip.ParseOptions{})
			return err == nil && containsUserInHeaders(event.Headers)
		}
		return
	}
	matcher, proofAware := filter.(capturepolicy.SelectionProofMatcher)
	if direct {
		if proofAware {
			env.CurrentCaptureSelection = func() bool { valid, _ := matcher.CurrentSelection(proof); return valid }
		} else {
			env.CurrentCaptureSelection = func() bool { return filter.MatchPacket(packet) }
		}
		return
	}
	var inherited func() bool
	if buffer != nil {
		inherited = buffer.SIPSelectionCheck(callID)
	}
	if inherited == nil {
		env.CurrentCaptureSelection = func() bool { return false }
		return
	}
	// Association remains live while multipart content is held, and is checked
	// again at first producer admission. Subsequent publication checks only the
	// original rule lifetimes, never the expired analysis cache.
	if proofAware && env.LocalSelection != nil && len(env.LocalSelection.Owners) > 0 {
		inheritedProof := buffer.frozenSelectionProof(callID)
		if len(inheritedProof) > 0 {
			env.CurrentCaptureAssociation = inherited
			env.CurrentCaptureSelection = func() bool {
				valid, _ := matcher.CurrentSelection(inheritedProof)
				return valid
			}
			return
		}
	}
	env.CurrentCaptureSelection = inherited
}
