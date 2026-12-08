//go:build tap || all

package voip

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type tapCallRegistry interface {
	ProcessReassembledSIPResult(pipeline.SIPResult) (*data.PacketMetadata, error)
	CompleteCall(string)
}

type tapSelections struct {
	mu          sync.RWMutex
	m           map[string]struct{}
	proofs      map[string]capturepolicy.FilterSelectionProof
	leases      map[string]*sipretention.Lease
	proofLeases map[string]*sipretention.Lease
	matcher     capturepolicy.SelectionProofMatcher
}

func (s *tapSelections) Selected(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.m[id]
	if ok && s.matcher != nil {
		ok, _ = s.matcher.CurrentSelection(s.proofs[id])
	}
	return ok
}
func (s *tapSelections) MarkSelected(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.m[id]; !exists {
		s.m[strings.Clone(id)] = struct{}{}
	}
}
func (s *tapSelections) SelectionRetentionCost(id string) (sipflow.RetentionCost, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, exists := s.m[id]; exists {
		return sipflow.RetentionCost{}, nil
	}
	return sipflow.RetentionCost{Payload: uint64(len(id)), Metadata: uint64(2*unsafe.Sizeof("") + unsafe.Sizeof((*sipretention.Lease)(nil)))}, nil
}
func (s *tapSelections) MarkSelectedRetained(id string, lease *sipretention.Lease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.m[id]; exists {
		return nil
	}
	if lease == nil {
		return sipflow.ErrRetainedInput
	}
	retained, err := lease.Retain()
	if err != nil {
		return err
	}
	payload, metadata := retained.Costs()
	if payload < uint64(len(id)) || metadata < uint64(2*unsafe.Sizeof("")+unsafe.Sizeof((*sipretention.Lease)(nil))) {
		retained.Release()
		return sipflow.ErrRetainedInput
	}
	ownedID := strings.Clone(id)
	if s.leases == nil {
		s.leases = make(map[string]*sipretention.Lease)
	}
	s.m[ownedID] = struct{}{}
	s.leases[ownedID] = retained
	return nil
}
func (s *tapSelections) Forget(id string) {
	s.mu.Lock()
	delete(s.m, id)
	delete(s.proofs, id)
	s.leases[id].Release()
	s.proofLeases[id].Release()
	delete(s.leases, id)
	delete(s.proofLeases, id)
	s.mu.Unlock()
}

func (s *tapSelections) closeRetention() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lease := range s.leases {
		lease.Release()
	}
	for _, lease := range s.proofLeases {
		lease.Release()
	}
	clear(s.m)
	clear(s.proofs)
	clear(s.leases)
	clear(s.proofLeases)
}

// mergeProof reserves the complete replacement before cloning or mutation.
// Prior and replacement proofs coexist until the new owned map is published.
func (s *tapSelections) mergeProof(owner *sipretention.Owner, id string, matcher capturepolicy.SelectionProofMatcher, proof capturepolicy.FilterSelectionProof) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cost := sipflow.RetentionCost{Payload: uint64(len(id)), Metadata: uint64(2*unsafe.Sizeof("") + unsafe.Sizeof(capturepolicy.FilterSelectionProof{}) + unsafe.Sizeof((*sipretention.Lease)(nil)))}
	for _, candidate := range []capturepolicy.FilterSelectionProof{s.proofs[id], proof} {
		for key := range candidate {
			if err := cost.Add(sipflow.RetentionCost{Payload: uint64(len(key)), Metadata: uint64(unsafe.Sizeof("") + unsafe.Sizeof([32]byte{}))}); err != nil {
				return err
			}
		}
	}
	// MergeCurrentProofs allocates temporary singleton maps while checking
	// predicate generations. Reserve their logical entry workspace as well.
	if cost.Metadata > math.MaxUint64-uint64(unsafe.Sizeof("")+unsafe.Sizeof([32]byte{})) {
		return sipretention.ErrTooLarge
	}
	cost.Metadata += uint64(unsafe.Sizeof("") + unsafe.Sizeof([32]byte{}))
	lease, err := owner.TryReserve(cost.Payload, cost.Metadata)
	if err != nil {
		return err
	}
	merged := make(capturepolicy.FilterSelectionProof, len(s.proofs[id])+len(proof))
	for key, value := range proof {
		merged[strings.Clone(key)] = value
	}
	for key, value := range s.proofs[id] {
		if _, newer := merged[key]; newer {
			continue
		}
		if valid, _ := matcher.CurrentSelection(capturepolicy.FilterSelectionProof{key: value}); valid {
			merged[strings.Clone(key)] = value
		}
	}
	ownedID := strings.Clone(id)
	oldLease := s.proofLeases[id]
	if s.proofs == nil {
		s.proofs = make(map[string]capturepolicy.FilterSelectionProof)
	}
	if s.proofLeases == nil {
		s.proofLeases = make(map[string]*sipretention.Lease)
	}
	delete(s.proofs, id)
	delete(s.proofLeases, id)
	s.proofs[ownedID], s.proofLeases[ownedID] = merged, lease
	oldLease.Release()
	return nil
}

type tapTerminalResponses struct{}

func (tapTerminalResponses) Completes(e sharedsip.Event) bool {
	return e.ResponseCode >= 200 && e.CSeqMethod == "BYE"
}

type tapRegistryAdapter struct {
	registry tapCallRegistry
	handler  *TapTCPHandler
}

type nativeTapRegistry interface {
	PrepareReassembledSIPResult(pipeline.SIPResult, sipflow.RegistryLeases) (voipprocessor.ReassembledSIPObservation, error)
}

func nativeTapObservation(observed voipprocessor.ReassembledSIPObservation) sipflow.RegistryObservation {
	return sipflow.RegistryObservation{Stateless: observed.Lifetime == (callregistry.Lifetime{}), SkipMetadataObserver: observed.SkipMetadata,
		Attachment: tapAttachment{metadata: observed.Metadata, lifetime: observed.Lifetime, complete: observed.AfterProcess,
			nativeLifecycle: true, callRejected: observed.CallRejected, callRetired: observed.CallRetired, callSignalingOnly: observed.CallSignalingOnly}}
}

func (a tapRegistryAdapter) Observe(r pipeline.SIPResult) (sipflow.RegistryObservation, error) {
	if a.registry == nil || r.Packet == nil {
		return sipflow.RegistryObservation{}, nil
	}
	if native, ok := a.registry.(nativeTapRegistry); ok {
		observed, err := native.PrepareReassembledSIPResult(r, sipflow.RegistryLeases{})
		return nativeTapObservation(observed), err
	}
	if scoped, ok := a.registry.(interface {
		ProcessReassembledSIPResultWithLifetime(pipeline.SIPResult) (*data.PacketMetadata, callregistry.Lifetime, error)
	}); ok {
		metadata, lifetime, err := scoped.ProcessReassembledSIPResultWithLifetime(r)
		stateless := a.handler != nil && a.handler.localSIPSelector.Configured() && lifetime == (callregistry.Lifetime{})
		return sipflow.RegistryObservation{Stateless: stateless, Attachment: tapAttachment{metadata: metadata, lifetime: lifetime}}, err
	}
	metadata, err := a.registry.ProcessReassembledSIPResult(r)
	if err != nil {
		return sipflow.RegistryObservation{}, err
	}
	return sipflow.RegistryObservation{Attachment: metadata}, nil
}
func (a tapRegistryAdapter) Complete(id string, _ time.Time) ([]pipeline.CallLifecycleObservation, error) {
	return nil, nil
}

type tapInjectionSink struct {
	ch            chan<- source.InjectedPacket
	capturePolicy *tapCapturePolicy
}

type tapAttachment struct {
	localSIPSelected  bool
	localSignalling   *source.LocalSignallingSelection
	directProof       capturepolicy.FilterSelectionProof
	remote            *tapRemoteReceipt
	lifetime          callregistry.Lifetime
	metadata          *data.PacketMetadata
	tcpOriginals      *TCPContributors // Borrowed until the injection sink settles the handoff.
	terminal          bool
	nativeLifecycle   bool
	callRejected      bool
	callRetired       bool
	callSignalingOnly bool
	complete          func()
	accepted          chan struct{}
}

func (s tapInjectionSink) HandleSIP(ctx context.Context, in sipflow.SinkInput) pipeline.Result {
	attachment, _ := in.Attachment.(tapAttachment)
	finishMuted := func() {
		if attachment.complete != nil {
			attachment.complete()
		}
		if attachment.accepted != nil {
			close(attachment.accepted)
		}
	}
	if s.capturePolicy != nil && s.capturePolicy.policies.Signalling == SignallingNone {
		finishMuted()
		return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
	}
	if receipt := attachment.remote; receipt != nil {
		var association RemoteCallAssociation
		current := false
		if s.capturePolicy != nil && s.capturePolicy.remote != nil && in.Result.Packet != nil {
			association, current = receipt.proof.ResolveCurrent(s.capturePolicy.remote, &receipt.event, captureadapter.ToPacketInfo(in.Result.Packet).Packet, in.Result.Packet.Source.InterfaceName)
		}
		if !current || association.CallID != in.Result.CallID || !receipt.proof.SameSelection(association) {
			if receipt.required {
				finishMuted()
				return pipeline.Result{Outcome: pipeline.OutcomeFiltered}
			}
			association.InheritedFilterIDs = nil
		}
		if in.Result.Packet != nil {
			tapFilterProvenance(in.Result.Packet, in.Result.Packet.DirectMatchedFilterIDs, association.InheritedFilterIDs)
		}
	}
	metadata := attachment.metadata
	if metadata == nil {
		metadata, _ = in.Attachment.(*data.PacketMetadata)
	}
	var metadataLease *sipretention.Lease
	if metadata == nil {
		var err error
		metadataLease, err = reserveSIPMetadata(in.Retention.Owner(), in.Result)
		if err != nil {
			finishMuted()
			return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: err}
		}
		metadata = metadataFromSIPResult(in.Result)
	}
	var retained *sipflow.RetainedResult
	var originals *TCPContributors
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			retained.Release()
			metadataLease.Release()
			originals.Release()
		})
	}
	transferred := false
	defer func() {
		if !transferred {
			release()
		}
	}()

	if metadata.Sip == nil || in.Result.Packet == nil {
		finishMuted()
		return pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: fmt.Errorf("tap SIP registry returned no metadata")}
	}
	var retainErr error
	retained, retainErr = in.Retention.Retain()
	if retainErr != nil {
		finishMuted()
		return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: retainErr}
	}
	if attachment.tcpOriginals != nil {
		originals, retainErr = attachment.tcpOriginals.Retain()
		if retainErr != nil {
			finishMuted()
			return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: retainErr}
		}
	}
	var done chan struct{}
	callback := release

	if attachment.terminal {
		done = make(chan struct{})
		var processed sync.Once
		callback = func() {
			processed.Do(func() {
				release()
				if attachment.complete != nil {
					attachment.complete()
				}
				close(done)
			})
		}
	}
	info := captureadapter.ToPacketInfo(in.Result.Packet)
	var originalsGeneration uint64
	var nativeLiveTCP packetview.LiveTCPProvenance
	if originals != nil {
		info.TCPOriginals = originals.Records()
		originalsGeneration = originals.LiveCaptureGeneration()
		if originalsGeneration == 0 {
			info.TCPOriginalOrdinals, info.TCPOriginalFragmentCompletions = originals.finiteReplayObservation()
		} else {
			nativeLiveTCP, info.TCPOriginalOrdinals, info.TCPOriginalFragmentCompletions = originals.liveWireObservation()
		}
	}
	injected := source.InjectedPacket{PacketInfo: info, Metadata: metadata, CallLifetime: attachment.lifetime, AfterProcess: callback, SIPRetentionOwner: in.Retention.Owner(), LocalSIPSelected: attachment.localSIPSelected, ReleaseSIPResult: release, TCPOriginalsGeneration: originalsGeneration}
	injected.CallLifecycleRejected, injected.CallLifecycleRetired = attachment.callRejected, attachment.callRetired
	injected.CallLifecycleSignalingOnly = attachment.callSignalingOnly
	injected.NativeLiveTCPProvenance = nativeLiveTCP
	injected.LocalSignalling = attachment.localSignalling
	if s.capturePolicy != nil && s.capturePolicy.policies.Media == MediaProcessor {
		injected.RemoteSignallingEvaluated = true
		injected.DirectSignallingProof = attachment.directProof
		if receipt := attachment.remote; receipt != nil {
			proof := receipt.proof.Clone()
			injected.RemoteSignalling = &proof
		}
	}
	select {
	case s.ch <- injected:
		transferred = true
		if attachment.accepted != nil {
			close(attachment.accepted)
		}
	case <-ctx.Done():
		if attachment.accepted != nil {
			close(attachment.accepted)
		}
		return pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown, Err: ctx.Err()}
	default:
		if callback != nil {
			callback()
		}
		if attachment.accepted != nil {
			close(attachment.accepted)
		}
		return pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropQueueFull}
	}
	if !attachment.terminal {
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}
	select {
	case <-done:
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	case <-ctx.Done():
		return pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown, Err: ctx.Err()}
	}
}

func metadataFromSIPResult(r pipeline.SIPResult) *data.PacketMetadata {
	return &data.PacketMetadata{Sip: &data.SIPMetadata{
		CallId: r.CallID, FromUser: r.FromUser, ToUser: r.ToUser,
		FromTag: r.FromTag, ToTag: r.ToTag, FromUri: r.FromURI, ToUri: r.ToURI,
		Method: r.Method, CseqMethod: r.CSeqMethod, CseqNumber: r.CSeqNumber, ViaBranch: r.ViaBranch, ResponseCode: uint32(r.ResponseCode),
		MediaPorts:        sharedsip.MediaPorts(r.SDP),
		Sms:               grpcadapter.ToProtoSMS(r.SMS),
		PAssertedIdentity: r.PAssertedIdentity,
	}}
}

// TapTCPHandler adapts reassembled TCP messages to shared SIP orchestration.
type TapTCPHandler struct {
	localSIPSelector           *sipusers.Selector
	liveCorrelationIsolation   bool
	fileCorrelationIsolation   bool
	checkedFileCorrelation     bool
	singleReplayPCAPLayout     bool
	fileCorrelationDomain      uint32
	fileCorrelationDomainKnown bool
	sipRetention               *sipretention.Owner
	onSIPRetentionError        func(error)

	ctx              context.Context
	capturePolicy    *tapCapturePolicy
	packetChan       chan<- source.InjectedPacket
	appFilter        ApplicationFilter
	registry         tapCallRegistry
	mu               sync.Mutex
	flow             *sipflow.Orchestrator
	selections       *tapSelections
	metadataObserver sipflow.MetadataObserver
}

func NewTapTCPHandler(ch chan<- source.InjectedPacket) *TapTCPHandler {
	return NewTapTCPHandlerWithContext(context.Background(), ch)
}

// NewTapTCPHandlerWithContext binds sink handshakes to their capture owner.
// Canceling the owner releases pending output waits; Close still joins workers.
func NewTapTCPHandlerWithContext(ctx context.Context, ch chan<- source.InjectedPacket) *TapTCPHandler {
	return &TapTCPHandler{ctx: ctx, packetChan: ch, capturePolicy: &tapCapturePolicy{policies: CapturePolicies{Signalling: SignallingMatched, Media: MediaLocal}}}
}

func (h *TapTCPHandler) SetApplicationFilter(f ApplicationFilter) { h.appFilter = f }
func (h *TapTCPHandler) SetCallRegistry(r tapCallRegistry)        { h.registry = r }

// SetMetadataObserver wires the local admission bridge before reassembly starts.
func (h *TapTCPHandler) SetMetadataObserver(observer sipflow.MetadataObserver) {
	h.metadataObserver = observer
}

func (h *TapTCPHandler) ensureFlow() *sipflow.Orchestrator {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return h.flow
	}
	var registry sipflow.Registry = tapRegistryAdapter{registry: h.registry, handler: h}
	observer := h.metadataObserver
	if h.capturePolicy.policies.Media == MediaProcessor {
		registry = nil
		observer = nil
	}
	_, nativeLifecycle := h.registry.(nativeTapRegistry)
	nativeLifecycle = nativeLifecycle && registry != nil
	var selectionStore sipflow.SelectionStore
	if h.localSIPSelector.Configured() || nativeLifecycle {
		native, ok := h.registry.(interface{ SIPSelectionStore() sipflow.SelectionStore })
		if !ok {
			logger.Error("Local SIP selection requires native bounded selection ownership")
			return nil
		}
		selectionStore = native.SIPSelectionStore()
	} else {
		if h.selections == nil {
			h.selections = &tapSelections{m: make(map[string]struct{}), proofs: make(map[string]capturepolicy.FilterSelectionProof)}
			h.selections.matcher, _ = h.appFilter.(capturepolicy.SelectionProofMatcher)
		}
		selectionStore = h.selections
	}
	o, err := sipflow.New(sipflow.Config{DeferSelectionUntilRegistry: h.localSIPSelector.Configured() || nativeLifecycle, SIPRetention: h.sipRetention, OnSIPRetentionError: h.onSIPRetentionError, MetadataObserver: observer, SelectionPolicy: callregistry.StickySelectionPolicy{}, SelectionStore: selectionStore, SelectionKey: h.selectionKey, Registry: registry, Completion: tapTerminalResponses{}})
	if err != nil {
		logger.Error("Failed to create tap SIP orchestration", "error", err)
		return nil
	}
	queueSize := cap(h.packetChan)
	if queueSize < 1 {
		queueSize = 1
	}
	if err = o.RegisterSink("tap_processor", tapInjectionSink{ch: h.packetChan, capturePolicy: h.capturePolicy}, queueSize); err == nil {
		parent := h.ctx
		if parent == nil {
			parent = context.Background()
		}
		err = o.Start(parent)
	}
	if err != nil {
		logger.Error("Failed to start tap SIP orchestration", "error", err)
		return nil
	}
	h.flow = o
	return o
}

// RestartCapture reopens only parser/sink ownership after the preceding owner
// has been canceled and joined. Call selection proofs survive and are checked
// against current application authority when a subsequent message arrives.
func (h *TapTCPHandler) RestartCapture(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ctx = ctx
	h.flow = nil
}

func (h *TapTCPHandler) Close() {
	h.mu.Lock()
	o := h.flow
	h.mu.Unlock()
	if o != nil {
		o.Close()
	}
}

// CloseCaptureRetention retires selection ownership only at final capture end.
// Parser replacement keeps proofs and their leases across RestartCapture.
func (h *TapTCPHandler) CloseCaptureRetention() {
	h.mu.Lock()
	selections := h.selections
	h.mu.Unlock()
	if selections != nil {
		selections.closeRetention()
	}
}

func (h *TapTCPHandler) HandleSIPMessage(msg []byte, id, src, dst string, nf, tf gopacket.Flow) bool {
	return h.HandleSIPMessageAt(msg, id, src, dst, nf, tf, time.Now())
}

func (h *TapTCPHandler) HandleSIPMessageAt(msg []byte, id, src, dst string, nf, tf gopacket.Flow, at time.Time) bool {
	return h.handleSIPMessage(msg, nil, id, src, dst, nf, tf, at, pipeline.SourceProvenance{}, nil, nil)
}

func (h *TapTCPHandler) HandleParsedSIPMessage(msg []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow) bool {
	return h.HandleParsedSIPMessageFromSource(msg, event, src, dst, nf, tf, pipeline.SourceProvenance{})
}

// HandleParsedSIPMessageFromSource retains the actual source of the message's
// final byte. Streams may share framing across interfaces in the same domain;
// their synthesized messages must never inherit an unrelated configured source.
func (h *TapTCPHandler) HandleParsedSIPMessageFromSource(msg []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, provenance pipeline.SourceProvenance) bool {
	return h.handleSIPMessage(msg, &event, event.CallID, src, dst, nf, tf, event.Timestamp, provenance, nil, nil)
}

func (h *TapTCPHandler) handleSIPMessage(msg []byte, event *sharedsip.Event, id, src, dst string, nf, tf gopacket.Flow, at time.Time, provenance pipeline.SourceProvenance, parserLease *sipretention.Lease, originals *TCPContributors) bool {
	defer discardTCPBufferedPackets(nf, tf)
	if h.ctx != nil && h.ctx.Err() != nil {
		return false
	}
	if id == "" {
		return false
	}
	packetLease, reserveErr := reserveSIPPacket(h.sipRetention, msg, nf, provenance.NativeEncapsulationScope)
	if reserveErr != nil {
		if h.onSIPRetentionError != nil {
			h.onSIPRetentionError(reserveErr)
		}
		return false
	}
	defer packetLease.Release()
	link := layers.LinkTypeEthernet
	if physical := provenance.PacketProvenance; h.singleReplayPCAPLayout && provenance.Kind == pipeline.SourcePCAPReplay && physical != nil &&
		physical.Context.Format == offline.CaptureFormatPCAP && physical.OriginalLinkType == layers.LinkTypeRaw {
		link = layers.LinkTypeRaw
	}
	pkt, ok := buildSIPPacketInfoWithLink(msg, src, dst, nf, at, link)
	if !ok {
		logger.Warn("TCP SIP synthesis failed", "call_id", SanitizeCallIDForLogging(id))
		return false
	}
	pkt.Interface = provenance.InterfaceName
	pkt.SourceInterfaceID = provenance.InterfaceIndex
	pkt.SourcePath = provenance.InputFile
	pkt.SourceIndex = provenance.ArgumentIndex
	pkt.SourceSequence = provenance.LogicalSequence
	pkt.ObservationTime, pkt.ObservationTimeKnown = tcpSIPObservationProgress(provenance, originals)
	pkt.NativeEncapsulationScope = provenance.NativeEncapsulationScope
	if pkt.NativeEncapsulationScope.Available() {
		if err := capture.StampDerivedEncapsulation(pkt.Packet, pkt.NativeEncapsulationScope); err != nil {
			logger.Error("Refused derived SIP encapsulation", "error", err)
			return false
		}
	}
	pkt.ObservationScope = provenance.ObservationScope
	capture.StampObservationScope(pkt.Packet, pkt.ObservationScope)
	capture.StampCapturePolicy(pkt.Packet, provenance.CapturePolicyGeneration)
	pkt.Provenance = derivedVoIPPacketProvenance(provenance.PacketProvenance, pkt)
	if originals != nil {
		live := provenance.Kind == pipeline.SourceLiveCapture
		if !live && provenance.Kind != pipeline.SourcePCAPReplay || live != (originals.LiveCaptureGeneration() != 0) {
			originals = nil
		}
	}
	if h.capturePolicy.policies != (CapturePolicies{Signalling: SignallingMatched, Media: MediaLocal}) {
		return h.handlePolicySIP(pkt, event, msg, id, sharedsip.OptionsForEndpoints(at, src, dst), originals, parserLease, packetLease)
	}
	o := h.ensureFlow()
	if o == nil {
		return false
	}
	input, cleanupInput, inputErr := policySIPInput(o, msg, event, h.envelopeForPacket(pkt), sharedsip.OptionsForEndpoints(at, src, dst), []*sipretention.Lease{parserLease, packetLease})
	if inputErr != nil {
		o.ReportSIPRetentionError(inputErr)
		return false
	}
	defer cleanupInput()
	input.ExpectedCallID, input.FilterConfigured = id, true
	var direct bool
	input.Match = func(event sharedsip.Event) bool {
		if h.appFilter != nil {
			direct, _ = h.matchWithProof(id, pkt.Packet)
		} else {
			direct = containsUserInHeaders(event.Headers)
		}
		return direct
	}
	input.Validate = func(event sharedsip.Event) error {
		if !h.localSIPAllowed(event, input.Envelope) {
			return fmt.Errorf("SIP message lacks mandatory local qualification")
		}
		if event.CallID != id {
			return fmt.Errorf("reassembled Call-ID %q does not match framed Call-ID %q", event.CallID, id)
		}
		return ValidateCallIDForSecurity(event.CallID)
	}
	local, priorLifetime, err := h.prepareLiveTCPSelection(&input, id, pkt, packetLease)
	if err != nil {
		if sipflow.IsRetentionError(err) {
			o.ReportSIPRetentionError(err)
		} else {
			logger.Error("Resolve native live TCP SIP selection", "error", err)
		}
		return false
	}
	r := o.Analyze(input)
	defer r.Discard()
	if local != nil && r.Stage.Outcome == pipeline.OutcomeAccepted {
		attachment, ok := r.Attachment.(tapAttachment)
		if !ok {
			attachment.metadata, _ = r.Attachment.(*data.PacketMetadata)
		}
		if attachment.lifetime != priorLifetime {
			local.Inherited = nil
		}
		attachment.localSignalling = local
		r.Attachment = attachment
		if !local.Unfiltered {
			direct = len(local.Direct) != 0
		}
	}
	if originals != nil && (!direct || !h.hasDirectLocalSIP(input.Event)) {
		originals = nil
	}
	return h.dispatchSIP(o, r, originals)
}

func (h *TapTCPHandler) hasDirectLocalSIP(event *sharedsip.Event) bool {
	return !h.localSIPSelector.Configured() || event != nil && h.localSIPSelector.MatchHeaders(event.Headers)
}

// Freeze both admission branches before observing this message can change its
// call or sharing the packet lease with the asynchronous SIP sinks.
func (h *TapTCPHandler) prepareLiveTCPSelection(input *sipflow.Message, id string, pkt capture.PacketInfo, lease *sipretention.Lease) (*source.LocalSignallingSelection, callregistry.Lifetime, error) {
	var lifetime callregistry.Lifetime
	if input.Envelope.Source.Kind != pipeline.SourceLiveCapture {
		return nil, lifetime, nil
	}
	key, err := h.selectionKey(pipeline.SIPResult{CallID: id, Packet: input.Envelope})
	if err != nil {
		return nil, lifetime, err
	}
	payload, metadata := lease.Costs()
	cost := sipflow.RetentionCost{Payload: payload, Metadata: metadata}
	if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(source.LocalSignallingSelection{}))}); err != nil {
		return nil, lifetime, err
	}
	if err := lease.Resize(cost.Payload, cost.Metadata); err != nil {
		return nil, lifetime, err
	}
	local := &source.LocalSignallingSelection{Unfiltered: h.appFilter == nil}
	if registry, ok := h.registry.(interface {
		RetainCallSelection(string, *sipretention.Lease) (callregistry.Lifetime, capturepolicy.FilterSelectionProof, error)
	}); ok {
		lifetime, local.Inherited, err = registry.RetainCallSelection(key, lease)
		if err != nil {
			return nil, lifetime, err
		}
	}
	if matcher, ok := h.appFilter.(capturepolicy.SelectionProofMatcher); ok {
		matched, _, proof := matcher.MatchPacketWithSelectionProof(pkt.Packet)
		if matched {
			local.Direct, err = capturepolicy.RetainFilterSelectionProof(lease, proof)
			if err != nil {
				return nil, lifetime, err
			}
		}
		input.Match = func(sharedsip.Event) bool {
			if matched && h.selections != nil && !h.localSIPSelector.Configured() {
				if err := h.selections.mergeProof(h.sipRetention, key, matcher, local.Direct); err != nil && h.onSIPRetentionError != nil {
					h.onSIPRetentionError(err)
				}
			}
			return matched
		}
	}
	return local, lifetime, nil
}

func (h *TapTCPHandler) dispatchSIP(o *sipflow.Orchestrator, r sipflow.ProcessResult, originals *TCPContributors) bool {
	if r.Stage.Outcome == pipeline.OutcomeAccepted {
		attachment, _ := r.Attachment.(tapAttachment)
		metadata := attachment.metadata
		if metadata == nil {
			metadata, _ = r.Attachment.(*data.PacketMetadata)
		}
		accepted := make(chan struct{})
		complete := attachment.complete
		// The native registry owns transition invalidation. In particular a
		// continuable branch must keep the selection until the lifetime ends.
		if attachment.nativeLifecycle || h.capturePolicy.policies.Media == MediaProcessor {
			r.Terminal = false
		}
		if r.Terminal && h.registry != nil && (!h.localSIPSelector.Configured() || attachment.lifetime != (callregistry.Lifetime{})) {
			callID := r.SIP.CallID
			scope, scopeErr := h.correlationKey(r.SIP.Packet)
			if scopeErr != nil {
				return false
			}
			complete = func() {
				if scoped, ok := h.registry.(interface {
					CompleteCallScopeLifetime(string, string, callregistry.Lifetime)
				}); ok {
					scoped.CompleteCallScopeLifetime(callID, scope, attachment.lifetime)
					return
				}
				if scope != "" {
					return
				}
				if scoped, ok := h.registry.(interface {
					CompleteCallLifetime(string, callregistry.Lifetime)
				}); ok {
					scoped.CompleteCallLifetime(callID, attachment.lifetime)
				} else {
					h.registry.CompleteCall(callID)
				}
			}
		}
		attachment.metadata, attachment.terminal = metadata, r.Terminal || complete != nil
		attachment.complete, attachment.accepted, attachment.localSIPSelected = complete, accepted, true
		attachment.tcpOriginals = originals
		r.Attachment = attachment
		r = o.Dispatch(r)
		if sinkResult, ok := r.Sinks["tap_processor"]; ok && sinkResult.Outcome == pipeline.OutcomeAccepted {
			<-accepted
		} else if complete != nil {
			complete()
		}
	}
	return h.capturePolicy.policies.Signalling != SignallingNone && r.Stage.Outcome == pipeline.OutcomeAccepted
}

func (h *TapTCPHandler) matchWithProof(id string, packet gopacket.Packet) (bool, []string) {
	if h.fileCorrelationIsolation {
		scope := ""
		if observed := capture.PacketObservationScope(packet); observed.InputFile() != "" {
			origin := pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, ObservationScope: observed}
			if h.checkedFileCorrelation {
				if prefix, known := capture.PacketEncapsulationScope(packet); known {
					origin.NativeEncapsulationScope = prefix
				}
			}
			var err error
			scope, err = h.correlationKey(&pipeline.PacketEnvelope{Source: origin})
			if err != nil {
				return false, nil
			}
		}
		id = voipprocessor.NativeCallKey(id, scope)
	}
	if matcher, ok := h.appFilter.(capturepolicy.SelectionProofMatcher); ok {
		matched, ids, proof := matcher.MatchPacketWithSelectionProof(packet)
		if matched && h.selections != nil && !h.localSIPSelector.Configured() {
			if err := h.selections.mergeProof(h.sipRetention, id, matcher, proof); err != nil {
				if h.onSIPRetentionError != nil {
					h.onSIPRetentionError(err)
				}
			}
		}
		return matched, ids
	}
	if withIDs, ok := h.appFilter.(interface {
		MatchPacketWithIDs(gopacket.Packet) (bool, []string)
	}); ok {
		return withIDs.MatchPacketWithIDs(packet)
	}
	return h.appFilter != nil && h.appFilter.MatchPacket(packet), nil
}

func (h *TapTCPHandler) HandleRetainedParsedSIPMessageFromSource(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, provenance pipeline.SourceProvenance, lease *sipretention.Lease) bool {
	return h.HandleRetainedParsedSIPMessageWithTCPOriginals(message, event, src, dst, nf, tf, provenance, lease, nil)
}

// HandleRetainedParsedSIPMessageWithTCPOriginals borrows the collector's
// contributors until the sink settles the handoff to LocalSource.
func (h *TapTCPHandler) HandleRetainedParsedSIPMessageWithTCPOriginals(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, provenance pipeline.SourceProvenance, lease *sipretention.Lease, originals *TCPContributors) bool {
	return h.handleSIPMessage(message, &event, event.CallID, src, dst, nf, tf, event.Timestamp, provenance, lease, originals)
}

type retainedTapRegistry interface {
	PlanReassembledSIPRetention(pipeline.SIPResult) (sipflow.RegistryRetention, error)
	ProcessReassembledSIPResultRetained(pipeline.SIPResult, sipflow.RegistryLeases) (*data.PacketMetadata, callregistry.Lifetime, error)
}

func (a tapRegistryAdapter) RetentionPlan(result pipeline.SIPResult) (sipflow.RegistryRetention, error) {
	plan := sipflow.RegistryRetention{Attachment: sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(tapAttachment{})) + uint64(unsafe.Sizeof(sync.Once{})) + 128}}
	if a.registry == nil {
		return plan, nil
	}
	registry, ok := a.registry.(retainedTapRegistry)
	if !ok {
		return sipflow.RegistryRetention{}, sipflow.ErrRetentionContract
	}
	downstream, err := registry.PlanReassembledSIPRetention(result)
	if err != nil {
		return sipflow.RegistryRetention{}, err
	}
	if err = plan.Attachment.Add(downstream.Attachment); err != nil {
		return sipflow.RegistryRetention{}, err
	}
	plan.State = downstream.State
	return plan, nil
}

func (a tapRegistryAdapter) ObserveRetained(result pipeline.SIPResult, leases sipflow.RegistryLeases) (sipflow.RegistryObservation, error) {
	if a.registry == nil || result.Packet == nil {
		return sipflow.RegistryObservation{}, nil
	}
	if native, ok := a.registry.(nativeTapRegistry); ok {
		observed, err := native.PrepareReassembledSIPResult(result, leases)
		return nativeTapObservation(observed), err
	}
	registry, ok := a.registry.(retainedTapRegistry)
	if !ok {
		return sipflow.RegistryObservation{}, sipflow.ErrRetentionContract
	}
	metadata, lifetime, err := registry.ProcessReassembledSIPResultRetained(result, leases)
	stateless := a.handler != nil && a.handler.localSIPSelector.Configured() && lifetime == (callregistry.Lifetime{})
	return sipflow.RegistryObservation{Stateless: stateless, Attachment: tapAttachment{metadata: metadata, lifetime: lifetime}}, err
}

func (h *TapTCPHandler) SIPRetentionOwner() *sipretention.Owner { return h.sipRetention }

// DrainSIP waits for accepted sink callbacks without closing parser ownership.
// Capture owners must first join native parser work that can still dispatch.
func (h *TapTCPHandler) DrainSIP(ctx context.Context) error {
	h.mu.Lock()
	flow := h.flow
	h.mu.Unlock()
	if flow == nil {
		return nil
	}
	return flow.Drain(ctx)
}

// SetFileCorrelationIsolation binds native file ownership before parser startup.
func (h *TapTCPHandler) SetFileCorrelationIsolation(enabled bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("file correlation isolation is startup-bound")
	}
	h.fileCorrelationIsolation = enabled
	return nil
}

// SetCheckedFileCorrelation binds tap's checked private replay scope before
// startup. Legacy file callers can keep the physical-only association.
func (h *TapTCPHandler) SetCheckedFileCorrelation(enabled bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil || enabled && !h.fileCorrelationIsolation {
		return fmt.Errorf("checked correlation requires startup-bound file isolation")
	}
	h.checkedFileCorrelation = enabled
	return nil
}

// SetSingleReplayPCAPLayout lets a native tap preserve the common Raw framing
// of physical records and synthetic fallback in a single classic capture.
func (h *TapTCPHandler) SetSingleReplayPCAPLayout(enabled bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("tap TCP replay layout must be selected before reassembly starts")
	}
	h.singleReplayPCAPLayout = enabled
	return nil
}
func (h *TapTCPHandler) correlationKey(envelope *pipeline.PacketEnvelope) (string, error) {
	if envelope != nil && envelope.Source.Kind == pipeline.SourceLiveCapture {
		if !h.liveCorrelationIsolation {
			return "", nil
		}
		return captureadapter.LiveCorrelationKey(envelope)
	}
	if !h.fileCorrelationIsolation {
		return "", nil
	}
	return voipprocessor.NativeFileAssociationKey(envelope, h.fileCorrelationDomain, h.fileCorrelationDomainKnown, h.checkedFileCorrelation)
}
func (h *TapTCPHandler) selectionKey(result pipeline.SIPResult) (string, error) {
	if !h.fileCorrelationIsolation && !h.liveCorrelationIsolation {
		return result.CallID, nil
	}
	scope, err := h.correlationKey(result.Packet)
	if err != nil {
		return "", err
	}
	return voipprocessor.NativeCallKey(result.CallID, scope), nil
}

// SetFileCorrelationDomain binds the configured local domain before startup.
// The supplied packet's physical observation domain remains unchanged.
func (h *TapTCPHandler) SetFileCorrelationDomain(domain uint32) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("file correlation domain is startup-bound")
	}
	h.fileCorrelationDomain, h.fileCorrelationDomainKnown = domain, true
	return nil
}

// envelopeForPacket binds the configured native owner before metadata observers
// run. It does not replace captured observation-domain evidence.
func (h *TapTCPHandler) envelopeForPacket(info capture.PacketInfo) *pipeline.PacketEnvelope {
	envelope := envelopeForObservedVoIPPacket(info)
	if envelope.Source.Kind == pipeline.SourcePCAPReplay && h.fileCorrelationIsolation || envelope.Source.Kind == pipeline.SourceLiveCapture && h.liveCorrelationIsolation {
		envelope.Source.NativeCallDomain = h.fileCorrelationDomain
		envelope.Source.NativeCallDomainKnown = h.fileCorrelationDomainKnown
	}
	return envelope
}

// SetLiveCorrelationIsolation binds checked native live ownership before startup.
func (h *TapTCPHandler) SetLiveCorrelationIsolation(enabled bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("live correlation isolation is startup-bound")
	}
	h.liveCorrelationIsolation = enabled
	return nil
}

// SetLocalSIPSelector installs an immutable mandatory selector before flow admission.
func (h *TapTCPHandler) SetLocalSIPSelector(selector *sipusers.Selector) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.flow != nil {
		return fmt.Errorf("local SIP selector must be installed before reassembly")
	}
	h.localSIPSelector = selector
	return nil
}

func (h *TapTCPHandler) localSIPAllowed(event sharedsip.Event, envelope *pipeline.PacketEnvelope) bool {
	if !h.localSIPSelector.Configured() {
		return true
	}
	if registry, ok := h.registry.(interface {
		LocalSIPAllowed(sharedsip.Event, *pipeline.PacketEnvelope) bool
	}); ok {
		return registry.LocalSIPAllowed(event, envelope)
	}
	return h.localSIPSelector.MatchHeaders(event.Headers)
}
