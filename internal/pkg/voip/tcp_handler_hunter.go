//go:build hunter || all

package voip

import (
	"context"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	mediaadaptor "github.com/endorses/lippycat/internal/pkg/voip/admission"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PacketForwarder is an interface for forwarding packets (implemented by Hunter)
type PacketForwarder interface {
	// ForwardPacketWithMetadata forwards a packet with embedded metadata, interface name, and link type
	ForwardPacketWithMetadata(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType) error
}

// PacketForwarderWithObservedCaptureBoundary serializes asynchronous state mutation
// with capture-policy replacement and rejects stale source observations.
type PacketForwarderWithObservedCaptureBoundary interface {
	WithObservedCaptureBoundary(uint64, func() bool) bool
}

// PacketForwarderWithFilterProvenance is implemented by forwarders that can
// preserve direct versus call-inherited filter evidence across gRPC.
type PacketForwarderWithFilterProvenance interface {
	ForwardPacketWithFilterProvenance(packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType, directFilterIDs, inheritedFilterIDs []string) error
}

// PacketForwarderWithSelectionCheck preserves a current temporary selection
// check until the forwarding producer seals a batch or durable spool record.
type PacketForwarderWithSelectionCheck interface {
	ForwardPacketWithSelectionCheck(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType, []string, []string, func() bool) error
}

func forwardPacketWithSelectionCheck(forwarder PacketForwarder, packet gopacket.Packet, metadata *data.PacketMetadata, iface string, link layers.LinkType, direct, inherited []string, current func() bool) error {
	if checked, ok := forwarder.(PacketForwarderWithSelectionCheck); ok {
		return checked.ForwardPacketWithSelectionCheck(packet, metadata, iface, link, direct, inherited, current)
	}
	if current != nil && !current() {
		return nil
	}
	return forwardPacketWithFilterProvenance(forwarder, packet, metadata, iface, link, direct, inherited)
}

// PacketForwarderWithCaptureSelectionProof preserves signed public selection
// evidence and its current-state callback together until producer acceptance.
type PacketForwarderWithCaptureSelectionProof interface {
	ForwardPacketWithCaptureSelectionProof(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType, []string, []string, []byte, func() bool) error
}

// PacketForwarderWithPacketInfoCaptureSelectionProof retains local file origin
// facts alongside selection evidence until the forwarding producer accepts it.
type PacketForwarderWithPacketInfoCaptureSelectionProof interface {
	ForwardPacketInfoWithCaptureSelectionProof(capture.PacketInfo, *data.PacketMetadata, []string, []string, []byte, func() bool) error
}

func forwardPacketInfoWithCaptureSelectionProof(forwarder PacketForwarder, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, proof []byte, current func() bool) error {
	if typed, ok := forwarder.(PacketForwarderWithPacketInfoCaptureSelectionProof); ok {
		return typed.ForwardPacketInfoWithCaptureSelectionProof(info, metadata, direct, inherited, append([]byte(nil), proof...), current)
	}
	return forwardPacketWithCaptureSelectionProof(forwarder, info.Packet, metadata, info.Interface, info.LinkType, direct, inherited, proof, current)
}

func forwardPacketWithCaptureSelectionProof(forwarder PacketForwarder, packet gopacket.Packet, metadata *data.PacketMetadata, iface string, link layers.LinkType, direct, inherited []string, proof []byte, current func() bool) error {
	if len(proof) == 0 {
		return forwardPacketWithSelectionCheck(forwarder, packet, metadata, iface, link, direct, inherited, current)
	}
	if typed, ok := forwarder.(PacketForwarderWithCaptureSelectionProof); ok {
		return typed.ForwardPacketWithCaptureSelectionProof(packet, metadata, iface, link, direct, inherited, append([]byte(nil), proof...), current)
	}
	return fmt.Errorf("forwarder cannot preserve capture-selection proof")
}

type packetFilterWithIDs interface {
	MatchPacketWithIDs(gopacket.Packet) (bool, []string)
}

func matchPacketWithIDs(filter ApplicationFilter, packet gopacket.Packet) (bool, []string) {
	if filter == nil {
		return false, nil
	}
	if withIDs, ok := filter.(packetFilterWithIDs); ok {
		return withIDs.MatchPacketWithIDs(packet)
	}
	return filter.MatchPacket(packet), nil
}

func setHunterFilterProvenance(env *pipeline.PacketEnvelope, direct, inherited []string) {
	if env == nil {
		return
	}
	env.DirectMatchedFilterIDs = stableFilterIDs(direct)
	env.InheritedMatchedFilterIDs = stableFilterIDs(inherited)
	combined := append(append([]string(nil), direct...), inherited...)
	env.MatchedFilterIDs = stableFilterIDs(combined)
}

func forwardPacketWithFilterProvenance(forwarder PacketForwarder, packet gopacket.Packet, metadata *data.PacketMetadata, interfaceName string, linkType layers.LinkType, directFilterIDs, inheritedFilterIDs []string) error {
	if provenanceForwarder, ok := forwarder.(PacketForwarderWithFilterProvenance); ok {
		return provenanceForwarder.ForwardPacketWithFilterProvenance(packet, metadata, interfaceName, linkType, directFilterIDs, inheritedFilterIDs)
	}
	return forwarder.ForwardPacketWithMetadata(packet, metadata, interfaceName, linkType)
}

// HunterForwardHandler handles SIP messages for hunter mode (lc hunt voip)
// It checks filters, extracts metadata, and forwards matched calls to processor
type HunterForwardHandler struct {
	sipRetention        *sipretention.Owner
	onSIPRetentionError func(error)

	ctx               context.Context
	capturePolicy     *hunterCapturePolicy
	admission         *mediaadaptor.Bridge
	captureInterface  string
	tracker           *CallTracker
	forwarder         PacketForwarder
	bufferMgr         *BufferManager
	appFilter         ApplicationFilter // Optional: for proper filter matching (supports phone_number, sip_user, etc.)
	selectionPolicy   *hunterSelectionPolicy
	orchestrator      *sipflow.Orchestrator
	finitePublication *finiteTCPSIPPublication
}

// NewHunterForwardHandler creates a handler for hunter packet forwarding
func NewHunterForwardHandler(tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *HunterForwardHandler {
	return NewHunterForwardHandlerWithContext(context.Background(), tracker, forwarder, bufferMgr)
}

// NewHunterForwardHandlerWithContext binds asynchronous sink work to its capture owner.
func NewHunterForwardHandlerWithContext(ctx context.Context, tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *HunterForwardHandler {
	if tracker != nil && bufferMgr != nil {
		bufferMgr.BindRegistry(tracker.AdmissionRegistry(), tracker.config.MaxEndpointsPerCall)
		tracker.sdpReporter.Disable()
	}
	h := &HunterForwardHandler{ctx: ctx,
		capturePolicy:   defaultHunterCapturePolicy(),
		tracker:         tracker,
		forwarder:       forwarder,
		bufferMgr:       bufferMgr,
		selectionPolicy: newHunterSelectionPolicy(),
	}
	store := newHunterSelectionStore()
	if bufferMgr != nil {
		store.current = bufferMgr.SelectionProofCurrent
	}
	h.orchestrator = newHunterPolicySIPOrchestratorWithContext(ctx, forwarder, h.selectionPolicy, h.capturePolicy, store)
	return h
}

// SetApplicationFilter sets the application filter for proper filter matching.
// When set, this filter is used instead of the legacy sipusers.IsSurveiled() check.
// This supports all filter types including phone_number, sip_user, sipuri, ip_address, etc.
func (h *HunterForwardHandler) SetApplicationFilter(filter ApplicationFilter) {
	h.appFilter = filter
	if h.bufferMgr != nil {
		h.bufferMgr.SetSelectionProofMatcher(filter)
	}
}

func (h *HunterForwardHandler) SetSelectionPolicy(policy callregistry.SelectionPolicy) {
	h.selectionPolicy.set(policy)
}

// Close drains accepted SIP forwarding and stops the handler-owned sink.
func (h *HunterForwardHandler) Close() {
	h.orchestrator.Close()
	if h.capturePolicy.sms != nil {
		h.capturePolicy.sms.Close()
	}
}

func (h *HunterForwardHandler) SIPStats() map[string]sipflow.SinkStats { return h.orchestrator.Stats() }

// HandleSIPMessage processes a complete SIP message for hunter forwarding.
// srcEndpoint and dstEndpoint are in "IP:port" format (e.g., "192.168.1.1:5060").
// netFlow is used for TCP packet buffer lookup.
//
// Per-message semantics: the TCP reassembly loop invokes this once for EACH
// complete SIP message reassembled from the stream. Each message is synthesized
// into a single packet carrying exactly that message's bytes (with the
// connection's real 5-tuple) and treated as an independent, matchable,
// forwardable unit — so every message on a long-lived TCP connection (e.g. five
// MT SMS-DELIVER, or an MO leg whose target only appears in From /
// P-Asserted-Identity) is matched and forwarded, not just the first. Matching
// runs against THIS message's SIP (not the first buffered packet of the flow),
// and forwarding delivers this message's own packet (not a drained whole-flow
// buffer), so there is no match-once-per-connection and no double-forwarding.
func (h *HunterForwardHandler) HandleSIPMessage(sipMessage []byte, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow) bool {
	return h.HandleSIPMessageAt(sipMessage, callID, srcEndpoint, dstEndpoint, netFlow, transportFlow, time.Now())
}

func (h *HunterForwardHandler) HandleSIPMessageAt(sipMessage []byte, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow, capturedAt time.Time) bool {
	return h.handleSIPMessage(sipMessage, nil, callID, srcEndpoint, dstEndpoint, netFlow, transportFlow, capturedAt, pipeline.SourceProvenance{}, nil, nil)
}

func (h *HunterForwardHandler) HandleParsedSIPMessage(sipMessage []byte, event sharedsip.Event, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow) bool {
	return h.HandleParsedSIPMessageFromSource(sipMessage, event, srcEndpoint, dstEndpoint, netFlow, transportFlow, pipeline.SourceProvenance{})
}

// HandleParsedSIPMessageFromSource preserves the completing segment source even
// when several interfaces share one observation-domain reassembly context.
func (h *HunterForwardHandler) HandleParsedSIPMessageFromSource(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, source pipeline.SourceProvenance) bool {
	return h.handleSIPMessage(message, &event, event.CallID, src, dst, nf, tf, event.Timestamp, source, nil, nil)
}

func (h *HunterForwardHandler) handleSIPMessage(sipMessage []byte, event *sharedsip.Event, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow, capturedAt time.Time, source pipeline.SourceProvenance, parserLease *sipretention.Lease, originals *TCPContributors) bool {
	publication := h.finitePublication
	physicalGeneration := originals.LiveCaptureGeneration()
	live := publication == nil && source.Kind == pipeline.SourceLiveCapture && physicalGeneration != 0
	finite := publication != nil && source.Kind == pipeline.SourcePCAPReplay && physicalGeneration == 0
	if !live && !finite {
		originals = nil
	}
	if publication != nil {
		if !publication.acquire(h.ctx) {
			return false
		}
		defer publication.release()
	}
	apply := func() bool {
		return h.handleObservedSIPMessage(sipMessage, event, callID, srcEndpoint, dstEndpoint, netFlow, transportFlow, capturedAt, source, parserLease, originals)
	}
	var selected bool
	if guarded, ok := h.forwarder.(PacketForwarderWithObservedCaptureBoundary); ok {
		selected = guarded.WithObservedCaptureBoundary(source.CapturePolicyGeneration, apply)
	} else {
		selected = apply()
	}
	// A TCP parser may yield here, after the policy guard releases. Keep
	// the parser's retained input charged until publication settles.
	if publication != nil && !publication.awaitPublication(h.ctx) {
		return false
	}
	return selected
}

func (h *HunterForwardHandler) handleObservedSIPMessage(sipMessage []byte, event *sharedsip.Event, callID string, srcEndpoint, dstEndpoint string, netFlow, transportFlow gopacket.Flow, capturedAt time.Time, source pipeline.SourceProvenance, parserLease *sipretention.Lease, originals *TCPContributors) bool {
	if callID == "" {
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	// Synthesize a packet carrying exactly this reassembled SIP message so both
	// matching and forwarding operate on THIS message rather than on the first
	// raw packet buffered for the whole flow.
	packetLease, reserveErr := reserveSIPPacket(h.sipRetention, sipMessage, netFlow, source.NativeEncapsulationScope)
	if reserveErr != nil {
		if h.onSIPRetentionError != nil {
			h.onSIPRetentionError(reserveErr)
		}
		return false
	}
	defer packetLease.Release()
	pkt, ok := buildSIPPacketInfo(sipMessage, srcEndpoint, dstEndpoint, netFlow, capturedAt)
	if !ok {
		logger.Warn("TCP SIP: failed to synthesize packet for message, dropping",
			"call_id", SanitizeCallIDForLogging(callID),
			"flow", srcEndpoint+"->"+dstEndpoint)
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}

	pkt.Interface = source.InterfaceName
	if pkt.Interface == "" {
		pkt.Interface = h.captureInterface
	}
	pkt.SourceInterfaceID = source.InterfaceIndex
	if originals.LiveCaptureGeneration() != 0 {
		pkt.Packet.Metadata().InterfaceIndex = int(source.InterfaceIndex)
	}
	pkt.SourcePath = source.InputFile
	pkt.SourceIndex = source.ArgumentIndex
	pkt.SourceSequence = source.LogicalSequence
	pkt.ObservationTime = source.ObservationTime
	pkt.ObservationTimeKnown = source.ObservationTimeKnown
	pkt.NativeEncapsulationScope = source.NativeEncapsulationScope
	if pkt.NativeEncapsulationScope.Available() {
		if err := capture.StampDerivedEncapsulation(pkt.Packet, pkt.NativeEncapsulationScope); err != nil {
			logger.Error("Refused derived SIP encapsulation", "error", err)
			return false
		}
	}
	pkt.ObservationScope = source.ObservationScope
	capture.StampObservationScope(pkt.Packet, pkt.ObservationScope)
	capture.StampCapturePolicy(pkt.Packet, source.CapturePolicyGeneration)
	pkt.Provenance = derivedVoIPPacketProvenance(source.PacketProvenance, pkt)
	if handled, forwarded := h.capturePolicy.policySIP(pkt, event, sipMessage, callID, sharedsip.OptionsForEndpoints(capturedAt, srcEndpoint, dstEndpoint), h.appFilter, h.orchestrator, h.tracker, h.bufferMgr, h.admission, originals, parserLease, packetLease); handled {
		discardTCPBufferedPackets(netFlow, transportFlow)
		return forwarded
	}
	scope, scopeErr := h.capturePolicy.correlationKey(pkt)
	if scopeErr != nil {
		logger.Error("Resolve hunter TCP file scope", "call_id", callID, "error", scopeErr)
		return false
	}
	key := HunterCallKey(callID, scope)
	directMatch, directFilterIDs, selectionProof := matchPacketWithSelectionProof(h.appFilter, pkt.Packet)
	var inheritedFilterIDs []string
	if h.bufferMgr != nil {
		inheritedFilterIDs = h.bufferMgr.MatchedFilterIDs(key)
	}
	envelope := h.capturePolicy.envelope(pkt)
	setHunterFilterProvenance(envelope, directFilterIDs, inheritedFilterIDs)
	input, cleanupInput, inputErr := policySIPInput(h.orchestrator, sipMessage, event, envelope, sharedsip.OptionsForEndpoints(capturedAt, srcEndpoint, dstEndpoint), []*sipretention.Lease{parserLease, packetLease})
	if inputErr != nil {
		h.orchestrator.ReportSIPRetentionError(inputErr)
		return false
	}
	defer cleanupInput()
	analysis := h.orchestrator.Analyze(sipflow.Message{
		Retention: input.Retention, EnvelopeRetention: input.EnvelopeRetention, Payload: sipMessage, Event: input.Event, ExpectedCallID: callID, Envelope: envelope,
		ParseOptions:     sharedsip.OptionsForEndpoints(capturedAt, srcEndpoint, dstEndpoint),
		FilterConfigured: true, DirectMatch: directMatch,
		Match: func(event sharedsip.Event) bool {
			return h.appFilter == nil && containsUserInHeaders(event.Headers)
		},
		Validate: func(event sharedsip.Event) error {
			return ValidateCallIDForSecurity(event.CallID)
		},
	})
	defer analysis.Discard()
	if analysis.Stage.Outcome != pipeline.OutcomeAccepted || analysis.SIP.CallID != callID {
		discardTCPBufferedPackets(netFlow, transportFlow)
		return false
	}
	if directMatch && h.bufferMgr != nil {
		h.bufferMgr.StoreMatchedSelection(key, directFilterIDs, selectionProof)
	}
	freezeHunterLocalSelection(envelope, h.bufferMgr, key, selectionProof)
	result, method := analysis.SIP, analysis.SIP.Method
	if method == "MESSAGE" || result.CSeqMethod == "MESSAGE" {
		freezeSMSSelection(envelope, h.appFilter, h.bufferMgr, pkt.Packet, key, directMatch, selectionProof, false)
	}
	h.capturePolicy.attachTCPOriginals(&analysis, originals, directMatch, selectionProof)
	h.orchestrator.Dispatch(analysis)
	// Every selected TCP dialog needs an immutable registry lifetime, including
	// delayed-offer messages without SDP and captures with kernel admission off.
	if call := h.tracker.GetOrCreateCallScopedAt(callID, scope, pkt.LinkType, pkt.Packet.Metadata().Timestamp); call != nil {
		call.SetCallInfoStateAt(method, pkt.Packet.Metadata().Timestamp)
		if h.admission != nil {
			if err := h.admission.Selected(result); err != nil {
				logger.Debug("Hunter TCP admission publication incomplete", "error", err)
			}
		}
	}

	metadata := &CallMetadata{
		CallID:            callID,
		CorrelationKey:    scope,
		From:              result.FromUser,
		To:                result.ToUser,
		FromTag:           result.FromTag,
		ToTag:             result.ToTag,
		PAssertedIdentity: result.PAssertedIdentity,
		Method:            method,
		CSeqMethod:        result.CSeqMethod,
		CSeqNumber:        result.CSeqNumber,
		ViaBranch:         result.ViaBranch,
		MediaPorts:        sharedsip.MediaPorts(result.SDP),
		ResponseCode:      uint32(result.ResponseCode),
		SDPBody:           string(result.SDP),
	}

	logger.Info("TCP SIP message matched filter, forwarding to processor",
		"call_id", SanitizeCallIDForLogging(callID),
		"from", metadata.From,
		"to", metadata.To,
		"method", method)

	// Extract RTP ports from SDP for future RTP packet association
	if len(result.SDP) > 0 {
		h.tracker.ExtractPortFromSDP(string(result.SDP), key)
	}

	// Register the call as matched so its RTP media and later in-dialog messages
	// (BYE/CANCEL) are forwarded too.
	if h.bufferMgr != nil && !analysis.Terminal {
		h.bufferMgr.MarkCallMatched(key, metadata, "", layers.LinkTypeEthernet)
	}

	discardTCPBufferedPackets(netFlow, transportFlow)
	return true
}

// matchesMessage checks if a single reassembled SIP message matches any
// configured filter. It runs the ApplicationFilter against the synthesized
// per-message packet (whose application payload is exactly this SIP message),
// so matching reflects the identity headers of THIS message. Falls back to the
// legacy containsUserInHeaders() check when no ApplicationFilter is configured.
func (h *HunterForwardHandler) matchesMessage(pkt capture.PacketInfo, headers map[string]string) bool {
	if h.appFilter != nil && pkt.Packet != nil {
		return h.appFilter.MatchPacket(pkt.Packet)
	}
	// Legacy fallback: use sipusers.IsSurveiled() via containsUserInHeaders()
	return containsUserInHeaders(headers)
}

// SetCapturePolicies configures independent source policies before capture starts.
func (h *HunterForwardHandler) SetCapturePolicies(p CapturePolicies, resolver RemoteMediaResolver) error {
	return h.capturePolicy.set(p, resolver)
}

func matchPacketWithSelectionProof(filter ApplicationFilter, packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	if matcher, ok := filter.(capturepolicy.SelectionProofMatcher); ok {
		return matcher.MatchPacketWithSelectionProof(packet)
	}
	matched, ids := matchPacketWithIDs(filter, packet)
	return matched, ids, nil
}

func (h *HunterForwardHandler) HandleRetainedParsedSIPMessageFromSource(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, source pipeline.SourceProvenance, lease *sipretention.Lease) bool {
	return h.HandleRetainedParsedSIPMessageWithTCPOriginals(message, event, src, dst, nf, tf, source, lease, nil)
}

// HandleRetainedParsedSIPMessageWithTCPOriginals borrows the exact group
// through the finite parser's ordered handoff. The sink acquires its own
// reference before making the group available to the transport queue.
func (h *HunterForwardHandler) HandleRetainedParsedSIPMessageWithTCPOriginals(message []byte, event sharedsip.Event, src, dst string, nf, tf gopacket.Flow, source pipeline.SourceProvenance, lease *sipretention.Lease, originals *TCPContributors) bool {
	return h.handleSIPMessage(message, &event, event.CallID, src, dst, nf, tf, event.Timestamp, source, lease, originals)
}

func (h *HunterForwardHandler) SIPRetentionOwner() *sipretention.Owner { return h.sipRetention }

// CallCorrelationKey derives this handler's immutable configured logical owner.
func (h *HunterForwardHandler) CallCorrelationKey(source pipeline.SourceProvenance) (string, error) {
	return h.capturePolicy.sourceCorrelationKey(source)
}
