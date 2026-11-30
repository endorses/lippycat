//go:build hunter || all

package voip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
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

// ApplicationFilter is defined in application_filter.go (build tag
// hunter||tap||all) so both the hunter and tap packet handlers can use it.

// UDPPacketHandler processes UDP SIP/RTP packets for hunter mode with buffering
type UDPPacketHandler struct {
	sipRetention        *sipretention.Owner
	onSIPRetentionError func(error)

	ctx                     context.Context
	capturePolicy           *hunterCapturePolicy
	admission               *mediaadaptor.Bridge
	tracker                 *CallTracker
	forwarder               PacketForwarder
	bufferMgr               *BufferManager
	appFilter               ApplicationFilter // Optional: for proper filter matching (supports phone_number, sip_user, etc.)
	selectionPolicy         *hunterSelectionPolicy
	orchestrator            *sipflow.Orchestrator
	analysisMu              sync.Mutex
	bufferedSIP             map[string][]bufferedSIPAnalysis
	rtpAttributionMu        sync.Mutex
	rtpAttributionRecorder  func(uint64, uint64, uint64)
	rtpAttributionSaturated atomic.Bool
	inheritanceSuppressed   atomic.Uint64
	rtpOwnershipUnresolved  atomic.Uint64
	rtpOwnershipAmbiguous   atomic.Uint64
	lastAmbiguousWarning    atomic.Int64
}

type bufferedSIPAnalysis struct {
	result       sipflow.ProcessResult
	at           time.Time
	keyRetention *sipretention.Lease
}

type packetLevelFilterWithIDs interface {
	MatchPacketLevelWithIDs(gopacket.Packet) (bool, []string)
}

const maxBufferedSIPAnalysisCalls = 1024

const ambiguousRTPWarningInterval = time.Minute

// RTPAttributionStats uses one field per finite outcome rather than dynamic
// endpoint or Call-ID labels, keeping metric cardinality bounded.
type RTPAttributionStats struct {
	OwnershipUnresolved   uint64
	OwnershipAmbiguous    uint64
	InheritanceSuppressed uint64
	CountersSaturated     bool
}

func hashedMediaFlow(packet gopacket.Packet) string {
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return "unavailable"
	}
	endpoints := []string{
		packet.NetworkLayer().NetworkFlow().Src().String() + ":" + packet.TransportLayer().TransportFlow().Src().String(),
		packet.NetworkLayer().NetworkFlow().Dst().String() + ":" + packet.TransportLayer().TransportFlow().Dst().String(),
	}
	sort.Strings(endpoints)
	sum := sha256.Sum256([]byte(endpoints[0] + "\x00" + endpoints[1]))
	return hex.EncodeToString(sum[:8])
}

func (h *UDPPacketHandler) warnAmbiguousRTP(packet gopacket.Packet) {
	now := time.Now().UnixNano()
	last := h.lastAmbiguousWarning.Load()
	if last != 0 && now-last < ambiguousRTPWarningInterval.Nanoseconds() {
		return
	}
	if !h.lastAmbiguousWarning.CompareAndSwap(last, now) {
		return
	}
	logger.Warn("RTP ownership is ambiguous; suppressing identity inheritance",
		"resolution", "ambiguous",
		"flow_hash", hashedMediaFlow(packet))
}

// NewUDPPacketHandler creates a UDP packet handler for hunter mode
func NewUDPPacketHandler(tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *UDPPacketHandler {
	return NewUDPPacketHandlerWithContext(context.Background(), tracker, forwarder, bufferMgr)
}

// NewUDPPacketHandlerWithContext binds asynchronous sink work to its capture owner.
func NewUDPPacketHandlerWithContext(ctx context.Context, tracker *CallTracker, forwarder PacketForwarder, bufferMgr *BufferManager) *UDPPacketHandler {
	if tracker != nil && bufferMgr != nil {
		bufferMgr.BindRegistry(tracker.AdmissionRegistry(), tracker.config.MaxEndpointsPerCall)
		tracker.sdpReporter.Disable()
	}
	h := &UDPPacketHandler{ctx: ctx,
		capturePolicy:   defaultHunterCapturePolicy(),
		tracker:         tracker,
		forwarder:       forwarder,
		bufferMgr:       bufferMgr,
		selectionPolicy: newHunterSelectionPolicy(),
		bufferedSIP:     make(map[string][]bufferedSIPAnalysis),
	}
	store := newHunterSelectionStore()
	if bufferMgr != nil {
		store.current = bufferMgr.SelectionProofCurrent
	}
	h.orchestrator = newHunterPolicySIPOrchestratorWithContext(ctx, forwarder, h.selectionPolicy, h.capturePolicy, store)
	return h
}

func (h *UDPPacketHandler) Close() {
	h.analysisMu.Lock()
	for id, entries := range h.bufferedSIP {
		for _, entry := range entries {
			entry.result.Discard()
		}
		h.deleteAnalysisKeyLocked(id)
	}
	h.analysisMu.Unlock()
	h.orchestrator.Close()
	if h.capturePolicy.sms != nil {
		h.capturePolicy.sms.Close()
	}
}

func (h *UDPPacketHandler) SIPStats() map[string]sipflow.SinkStats { return h.orchestrator.Stats() }

// deleteAnalysisKeyLocked retires the independently owned cache namespace after
// its result slots have been discarded or transferred out of the map.
func (h *UDPPacketHandler) deleteAnalysisKeyLocked(key string) {
	entries := h.bufferedSIP[key]
	delete(h.bufferedSIP, key)
	if len(entries) > 0 {
		entries[0].keyRetention.Release()
	}
}

func (h *UDPPacketHandler) cacheAnalysis(callID string, result sipflow.ProcessResult) bool {
	h.analysisMu.Lock()
	evicted := make([]string, 0, 2)
	now := h.tracker.ObservationClock().Now()
	for id, entries := range h.bufferedSIP {
		if len(entries) == 0 || !now.Before(entries[0].at.Add(h.bufferMgr.maxAge)) {
			for _, entry := range entries {
				entry.result.Discard()
			}
			h.deleteAnalysisKeyLocked(id)
			evicted = append(evicted, id)
		}
	}
	if _, exists := h.bufferedSIP[callID]; !exists && len(h.bufferedSIP) >= maxBufferedSIPAnalysisCalls {
		var oldestID string
		var oldest time.Time
		for id, entries := range h.bufferedSIP {
			if len(entries) != 0 && (oldestID == "" || entries[0].at.Before(oldest)) {
				oldestID, oldest = id, entries[0].at
			}
		}
		if oldestID != "" {
			for _, entry := range h.bufferedSIP[oldestID] {
				entry.result.Discard()
			}
			h.deleteAnalysisKeyLocked(oldestID)
			evicted = append(evicted, oldestID)
		}
	}
	entries := h.bufferedSIP[callID]
	if len(entries) >= h.bufferMgr.maxSize {
		for _, entry := range entries {
			entry.result.Discard()
		}
		h.deleteAnalysisKeyLocked(callID)
		evicted = append(evicted, callID)
		entries = nil
	}
	var keyRetention *sipretention.Lease
	if len(entries) == 0 {
		cost := 2*uint64(len(callID)) + uint64(2*unsafe.Sizeof("")+unsafe.Sizeof((*sipretention.Lease)(nil)))
		lease, err := h.sipRetention.TryReserve(0, cost)
		if err != nil {
			h.analysisMu.Unlock()
			result.Discard()
			for _, id := range evicted {
				h.bufferMgr.DiscardBuffer(id)
			}
			h.tracker.reportSIPRetentionError(err)
			return false
		}
		keyRetention = lease
	}
	// A map overwrite may replace its stored string header. Always detach the
	// incoming key; the claim covers old/new key backing during replacement.
	callID = strings.Clone(callID)
	h.bufferedSIP[callID] = append(entries, bufferedSIPAnalysis{result: result, at: now, keyRetention: keyRetention})
	h.analysisMu.Unlock()
	// Never acquire BufferManager.mu while holding analysisMu: its match
	// callback takes the locks in the opposite order when draining analyses.
	for _, id := range evicted {
		h.bufferMgr.DiscardBuffer(id)
	}
	return true
}

func (h *UDPPacketHandler) takeAnalyses(callID string) []sipflow.ProcessResult {
	h.analysisMu.Lock()
	defer h.analysisMu.Unlock()
	entries := h.bufferedSIP[callID]
	h.deleteAnalysisKeyLocked(callID)
	if len(entries) > 0 && !h.tracker.ObservationClock().Now().Before(entries[0].at.Add(h.bufferMgr.maxAge)) {
		for _, entry := range entries {
			entry.result.Discard()
		}
		return nil
	}
	results := make([]sipflow.ProcessResult, len(entries))
	for i := range entries {
		results[i] = entries[i].result
	}
	return results
}

func (h *UDPPacketHandler) discardAnalyses(callID string) {
	h.analysisMu.Lock()
	for _, entry := range h.bufferedSIP[callID] {
		entry.result.Discard()
	}
	h.deleteAnalysisKeyLocked(callID)
	h.analysisMu.Unlock()
}

// SetApplicationFilter sets the application filter for proper filter matching.
// When set, this filter is used instead of the legacy sipusers.IsSurveiled() check.
// This supports all filter types including phone_number, sip_user, sipuri, ip_address, etc.
func (h *UDPPacketHandler) SetApplicationFilter(filter ApplicationFilter) {
	h.appFilter = filter
	if h.bufferMgr != nil {
		h.bufferMgr.SetSelectionProofMatcher(filter)
	}
}

func (h *UDPPacketHandler) SetSelectionPolicy(policy callregistry.SelectionPolicy) {
	h.selectionPolicy.set(policy)
}

// matchesFilter checks if a packet matches any configured filter.
// Uses ApplicationFilter if available (supports phone_number, sip_user, etc.)
// Falls back to legacy containsUserInHeaders() if no ApplicationFilter is set.
func (h *UDPPacketHandler) matchesFilter(packet gopacket.Packet, headers map[string]string) bool {
	// Use ApplicationFilter if available (Phase 2: proper multi-filter support)
	if h.appFilter != nil {
		return h.appFilter.MatchPacket(packet)
	}

	// Legacy fallback: use sipusers.IsSurveiled() via containsUserInHeaders()
	// This only supports sip_user filters, not phone_number or other filter types
	return containsUserInHeaders(headers)
}

// matchesFilterWithMetadata checks if call metadata matches any configured filter.
// Used by the buffer manager callback when checking filter after SDP is received.
func (h *UDPPacketHandler) matchesFilterWithMetadata(packet gopacket.Packet, m *CallMetadata) bool {
	// Use ApplicationFilter if available (Phase 2: proper multi-filter support)
	// The packet is passed to get full header matching capability
	if h.appFilter != nil {
		return h.appFilter.MatchPacket(packet)
	}

	// Legacy fallback: use sipusers.IsSurveiled() via containsUserInHeaders()
	return containsUserInHeaders(map[string]string{
		"from":                m.From,
		"to":                  m.To,
		"p-asserted-identity": m.PAssertedIdentity,
	})
}

// udpPacketMetadataView borrows immutable bytes and decoded layers while owning
// the metadata needed by packet-only forwarding callbacks.
type udpPacketMetadataView struct {
	gopacket.Packet
	metadata gopacket.PacketMetadata
}

func (p *udpPacketMetadataView) Metadata() *gopacket.PacketMetadata { return &p.metadata }

// HandleUDPPacket processes a UDP packet (SIP or RTP) with buffering
func (h *UDPPacketHandler) HandleUDPPacket(pkt capture.PacketInfo, layer *layers.UDP) bool {
	// Buffered media and legacy forwarding callbacks retain only the packet.
	// Other consumers may already share the captured packet, so a changed stamp
	// belongs to a private metadata view rather than the borrowed original.
	if pkt.ObservationScope.Available() && pkt.Packet != nil && pkt.Packet.Metadata() != nil && capture.PacketObservationScope(pkt.Packet) != pkt.ObservationScope {
		view := &udpPacketMetadataView{Packet: pkt.Packet, metadata: *pkt.Packet.Metadata()}
		view.metadata.AncillaryData = append([]any(nil), view.metadata.AncillaryData...)
		capture.StampObservationScope(view, pkt.ObservationScope)
		pkt.Packet = view
	}
	// Processor rules can authorize RTP/RTCP on ports conventionally used by SIP.
	if h.capturePolicy.policies.Media == MediaProcessor && validRemoteMediaPayload(layer.Payload) {
		return h.handleRTPPacket(pkt, layer)
	}
	// Explicit source policies use content detection for non-standard SIP ports;
	// the capture backend has already applied the operator capture predicates.
	if h.capturePolicy.policies != (CapturePolicies{Signalling: SignallingMatched, Media: MediaLocal}) && isSIPPacket(h.tracker, pkt.Packet) {
		return h.handleSIPPacket(pkt, layer)
	}
	// Handle SIP packets (port 5060 or 5061)
	if layer.SrcPort == SIPPort || layer.DstPort == SIPPort ||
		layer.SrcPort == SIPPortTLS || layer.DstPort == SIPPortTLS {
		return h.handleSIPPacket(pkt, layer)
	}

	// Handle potential RTP packets
	return h.handleRTPPacket(pkt, layer)
}

// handleSIPPacket processes a SIP packet with buffering
func (h *UDPPacketHandler) handleSIPPacket(pkt capture.PacketInfo, layer *layers.UDP) bool {
	packet := pkt.Packet
	interfaceName := pkt.Interface
	payload := layer.Payload

	// Get LinkType from the packet
	linkType := layers.LinkTypeEthernet // Default
	if linkLayer := packet.LinkLayer(); linkLayer != nil {
		linkType = layers.LinkType(linkLayer.LayerType())
	}

	opts := sharedsip.ParseOptions{Timestamp: packet.Metadata().Timestamp, SourcePort: uint16(layer.SrcPort), DestinationPort: uint16(layer.DstPort)}
	if network := packet.NetworkLayer(); network != nil {
		opts.SourceIP, opts.DestinationIP = network.NetworkFlow().Src().String(), network.NetworkFlow().Dst().String()
	}
	if handled, forwarded := h.capturePolicy.policySIP(pkt, nil, payload, "", opts, h.appFilter, h.orchestrator, h.tracker, h.bufferMgr, h.admission); handled {
		return forwarded
	}
	directMatch, directFilterIDs, selectionProof := matchPacketWithSelectionProof(h.appFilter, packet)
	envelope := h.capturePolicy.envelope(pkt)
	setHunterFilterProvenance(envelope, directFilterIDs, nil)
	analysis := h.orchestrator.Analyze(sipflow.Message{
		Payload: payload, Envelope: envelope, ParseOptions: opts,
		FilterConfigured: true, DirectMatch: directMatch,
		Match: func(event sharedsip.Event) bool {
			return h.appFilter == nil && containsUserInHeaders(event.Headers)
		},
		Validate: func(event sharedsip.Event) error {
			return ValidateCallIDForSecurity(event.CallID)
		},
	})
	if analysis.Stage.Outcome != pipeline.OutcomeAccepted {
		return false
	}
	result, rawCallID := analysis.SIP, analysis.SIP.CallID
	scope, scopeErr := h.capturePolicy.correlationKey(pkt)
	if scopeErr != nil {
		analysis.Discard()
		logger.Error("Resolve hunter SIP file scope", "call_id", rawCallID, "error", scopeErr)
		return false
	}
	callID := HunterCallKey(rawCallID, scope)
	freezeHunterLocalSelection(envelope, h.bufferMgr, callID, selectionProof)
	// Standalone MESSAGE transactions have no SDP or RTP to wait for. Their
	// independent SMS output gate, rather than the INVITE buffer, owns retention.
	if result.Method == "MESSAGE" || result.CSeqMethod == "MESSAGE" {
		freezeSMSSelection(envelope, h.appFilter, h.bufferMgr, packet, callID, directMatch, selectionProof, false)
		h.orchestrator.Dispatch(analysis)
		return true
	}
	inheritedFilterIDs := h.bufferMgr.MatchedFilterIDs(callID)
	setHunterFilterProvenance(envelope, directFilterIDs, inheritedFilterIDs)
	if directMatch {
		h.bufferMgr.StoreMatchedSelection(callID, directFilterIDs, selectionProof)
	}

	// Create call locally for TUI display (before filter check)
	// This ensures the TUI shows all calls, not just matched ones
	call := h.tracker.GetOrCreateCallScopedAt(rawCallID, scope, linkType, result.Timestamp)
	if call != nil {
		// Update call state based on SIP method
		call.SetCallInfoStateAt(result.Method, result.Timestamp)
	}

	// Extract SIP metadata
	metadata := &CallMetadata{
		CallID:            rawCallID,
		CorrelationKey:    scope,
		From:              result.From,
		To:                result.To,
		FromTag:           result.FromTag,
		ToTag:             result.ToTag,
		PAssertedIdentity: result.PAssertedIdentity,
		Method:            result.Method,
		CSeqMethod:        result.CSeqMethod,
		CSeqNumber:        result.CSeqNumber,
		ViaBranch:         result.ViaBranch,
		MediaPorts:        sharedsip.MediaPorts(result.SDP),
		ResponseCode:      uint32(result.ResponseCode),
		SDPBody:           string(result.SDP),
	}

	// Buffer the SIP packet with link type for proper PCAP writing.
	// Returns true once the call is matched, from which point every SIP packet
	// of the call is forwarded directly instead of buffered.
	wasMatched := h.bufferMgr.IsCallMatched(callID)
	if !wasMatched {
		if !h.cacheAnalysis(callID, analysis) {
			return false
		}
	}
	alreadyMatched := h.bufferMgr.AddSIPPacket(callID, packet, metadata, interfaceName, pkt.LinkType)

	hasSDP := len(result.SDP) > 0
	if h.admission != nil && call != nil {
		// The orchestrator already made the authoritative selection. Publish
		// retained/current SDP before any output buffering or forwarding.
		if err := h.admission.Selected(result); err != nil {
			logger.Debug("Hunter UDP admission publication incomplete", "error", err)
		}
		if snapshot, ok := h.tracker.registry.EndpointSnapshot(callID); ok && len(snapshot.Endpoints) > 0 {
			hasSDP = true
		}
	}
	method := metadata.Method

	if alreadyMatched {
		h.orchestrator.Dispatch(analysis)

		// A re-INVITE or delayed answer can move the media ports.
		if hasSDP {
			h.tracker.ExtractPortFromSDP(metadata.SDPBody, callID)
		}
		return true
	}

	// Call termination for a call that never matched: nothing to correlate it
	// with downstream, so discard rather than buffer it.
	if method == "BYE" || method == "CANCEL" {
		h.discardAnalyses(callID)
		logger.Debug("UDP call termination message for untracked call, discarding",
			"call_id", SanitizeCallIDForLogging(rawCallID),
			"method", method)
		return false
	}

	// Check filter if we have SDP (INVITE or 200 OK with m=audio)
	if hasSDP {
		// Make the exact SDP endpoints visible to the shared authoritative
		// resolver before any media can be stamped or forwarded.
		h.tracker.ExtractPortFromSDP(metadata.SDPBody, callID)
		// Use callback-based filter check for flexible handling
		// Note: 'packet' is captured by the closure for ApplicationFilter matching
		matched := h.bufferMgr.CheckFilterWithCallback(
			callID,
			// Analyze already applied direct or sticky call-level selection. Do not
			// re-run a message-only filter against the SDP packet and lose an
			// identity that appeared only on the earlier INVITE.
			func(*CallMetadata) bool { return true },
			func(callID string, packets []gopacket.Packet, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) {
				// Forward all buffered packets to processor
				h.forwardBufferedPackets(callID, packets, h.takeAnalyses(callID), metadata, interfaceName, linkType)

				// Extract RTP ports from SDP for future RTP association
				h.tracker.ExtractPortFromSDP(metadata.SDPBody, callID)
			},
		)

		if matched {
			logger.Info("UDP SIP call matched filter, packets forwarded",
				"call_id", SanitizeCallIDForLogging(rawCallID),
				"from", metadata.From,
				"to", metadata.To)
		} else {
			logger.Debug("UDP SIP call filtered out",
				"call_id", SanitizeCallIDForLogging(rawCallID))
		}

		return matched
	}

	// SIP packet buffered, waiting for SDP to check filter
	return false
}

// sipPacketMetadata builds the protobuf metadata carried alongside a forwarded
// SIP packet, so the processor can correlate it with the rest of the dialog.
func sipPacketMetadata(callID string, metadata *CallMetadata) *data.PacketMetadata {
	return &data.PacketMetadata{
		Sip: &data.SIPMetadata{
			CallId:            callID,
			FromUser:          extractUserFromSIPURI(metadata.From),
			ToUser:            extractUserFromSIPURI(metadata.To),
			FromTag:           metadata.FromTag,
			ToTag:             metadata.ToTag,
			FromUri:           extractFullSIPURI(metadata.From),
			ToUri:             extractFullSIPURI(metadata.To),
			Method:            metadata.Method,
			CseqMethod:        metadata.CSeqMethod,
			CseqNumber:        metadata.CSeqNumber,
			ViaBranch:         metadata.ViaBranch,
			MediaPorts:        metadata.MediaPorts,
			ResponseCode:      metadata.ResponseCode,
			PAssertedIdentity: metadata.PAssertedIdentity,
		},
	}
}

// handleRTPPacket processes a potential RTP packet with buffering
func (h *UDPPacketHandler) handleRTPPacket(pkt capture.PacketInfo, layer *layers.UDP) bool {
	packet := pkt.Packet
	interfaceName := pkt.Interface
	if h.capturePolicy.policies.Media == MediaProcessor {
		if h.capturePolicy.remote == nil || !validRemoteMediaPayload(layer.Payload) {
			return false
		}
		association, ok := h.capturePolicy.remote.ResolveMedia(packet, interfaceName)
		if !ok || association.CallID == "" {
			return false
		}
		association = association.Clone()
		// Processor rule/session validation is opaque even when an ordinary
		// remote association has no serialized selection-grant artifact.
		pkt.SelectionRevalidationOpaque = true
		var local *pipeline.LocalSelectionProof
		if association.MediaSelectionToken != ([32]byte{}) && len(association.CaptureSelectionProof) == 0 {
			local = &pipeline.LocalSelectionProof{RemoteMedia: association.MediaSelectionToken}
		}
		h.forwardRTPPacketWithProofAndLocal(association.CallID, pkt, layer, nil, association.InheritedFilterIDs, association.CaptureSelectionProof, func() bool {
			current, valid := h.capturePolicy.remote.ResolveMedia(packet, interfaceName)
			return valid && association.SameSelection(current)
		}, local)
		return true
	}
	dstPort := strconv.Itoa(int(layer.DstPort))
	srcPort := strconv.Itoa(int(layer.SrcPort))

	// Extract IP addresses for IP:PORT endpoint lookups
	var dstIP, srcIP string
	if netLayer := packet.NetworkLayer(); netLayer != nil {
		dstIP = netLayer.NetworkFlow().Dst().String()
		srcIP = netLayer.NetworkFlow().Src().String()
	}

	scope, scopeErr := h.capturePolicy.correlationKey(pkt)
	if scopeErr != nil {
		logger.Error("Resolve hunter media file scope", "error", scopeErr)
		return false
	}
	resolution := h.tracker.ResolveMediaPacketScoped(packet, scope)
	var directMatched bool
	var directFilterIDs []string
	var directProof capturepolicy.FilterSelectionProof
	if matcher, ok := h.appFilter.(packetLevelSelectionProofMatcher); ok {
		directMatched, directFilterIDs, directProof = matcher.MatchPacketLevelWithSelectionProof(packet)
	} else if filter, ok := h.appFilter.(packetLevelFilterWithIDs); ok {
		directMatched, directFilterIDs = filter.MatchPacketLevelWithIDs(packet)
	}
	if resolution.Status != callregistry.MediaResolved {
		var unresolved, ambiguous uint64
		switch resolution.Status {
		case callregistry.MediaUnresolved:
			unresolved = 1
		case callregistry.MediaAmbiguous:
			ambiguous = 1
		}
		h.recordRTPAttribution(unresolved, ambiguous, 1)
		if ambiguous != 0 {
			h.warnAmbiguousRTP(packet)
		}
		// Ambiguous or unresolved media cannot inherit identity selection, but a
		// direct packet-level IP/CIDR match remains authoritative on its own.
		if directMatched {
			h.forwardRTPPacketWithLocalSelection("", pkt, layer, directFilterIDs, nil, nil, &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(directProof)})
			return true
		}
		return false
	}
	// Exact endpoint ownership alone does not make STUN/DTLS media. Include
	// short RTCP receiver reports as well as packets with the basic RTP header.
	payload := layer.Payload
	mediaHeader := len(payload) >= 12 || (len(payload) >= 8 && payload[1] >= 192 && payload[1] <= 223)
	if h.admission != nil && mediaHeader && payload[0]>>6 == 2 {
		h.admission.RecordAttributedMediaScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime)
		if completeCorrelationPacket(packet) {
			h.admission.RecordAttributedPacketScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime, packet.Data())
		}
	}
	bufCallID := mediaResolutionKey(resolution)
	sourceEndpoint, destinationEndpoint := hunterEndpointKey(net.JoinHostPort(srcIP, srcPort), scope), hunterEndpointKey(net.JoinHostPort(dstIP, dstPort), scope)
	inheritedFilterIDs := h.bufferMgr.MatchedFilterIDsForResolution(resolution, sourceEndpoint, destinationEndpoint)
	if directMatched {
		// Direct evidence selects this packet independently. Do not also place it
		// in the call buffer, where a later identity decision could forward it a
		// second time under different provenance.
		local := &pipeline.PacketEnvelope{}
		freezeHunterLocalSelection(local, h.bufferMgr, bufCallID, directProof)
		h.forwardRTPPacketWithLocalSelection(resolution.CallID, pkt, layer, directFilterIDs, inheritedFilterIDs, nil, local.LocalSelection)
		return true
	}

	// Buffer only after the same resolved call owns one of these exact endpoints.
	shouldForward, accepted, inheritedFilterIDs := h.bufferMgr.AddResolvedRTPPacket(resolution, sourceEndpoint, destinationEndpoint, packet)
	if !accepted {
		return false
	}

	if shouldForward {
		// Call already matched, forward immediately with RTP metadata
		local := &pipeline.PacketEnvelope{}
		freezeHunterLocalSelection(local, h.bufferMgr, bufCallID, directProof)
		h.forwardRTPPacketWithLocalSelection(resolution.CallID, pkt, layer, directFilterIDs, inheritedFilterIDs, h.bufferMgr.MediaSelectionCheck(resolution, sourceEndpoint, destinationEndpoint), local.LocalSelection)
		return true
	}

	// Packet is buffered, waiting for filter decision
	return false
}

// forwardBufferedPackets forwards all buffered packets for a matched call
func (h *UDPPacketHandler) forwardBufferedPackets(callID string, packets []gopacket.Packet, analyses []sipflow.ProcessResult, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) {
	rawCallID, scope := callID, ""
	if metadata != nil {
		if metadata.CallID != "" {
			rawCallID = metadata.CallID
		}
		scope = metadata.CorrelationKey
	}
	defer func() {
		for _, analysis := range analyses {
			analysis.Discard()
		}
	}()
	// Forward all buffered packets (SIP + RTP) with appropriate metadata
	sipIndex := 0
	for _, pkt := range packets {
		// Check if this is an RTP packet by looking for UDP layer
		var packetMetadata *data.PacketMetadata

		if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			payload := udp.Payload

			// Try to parse as RTP (minimum 12 bytes, version 2)
			if len(payload) >= 12 {
				version := (payload[0] >> 6) & 0x03
				if version == 2 {
					// This is an RTP packet - extract RTP metadata
					payloadType := payload[1] & 0x7F
					sequence := uint32(payload[2])<<8 | uint32(payload[3])
					timestamp := uint32(payload[4])<<24 | uint32(payload[5])<<16 | uint32(payload[6])<<8 | uint32(payload[7])
					ssrc := uint32(payload[8])<<24 | uint32(payload[9])<<16 | uint32(payload[10])<<8 | uint32(payload[11])

					packetMetadata = &data.PacketMetadata{
						Sip: &data.SIPMetadata{
							CallId: rawCallID,
						},
						Rtp: &data.RTPMetadata{
							Ssrc:        ssrc,
							PayloadType: uint32(payloadType),
							Sequence:    sequence,
							Timestamp:   timestamp,
						},
					}
				}
			}
		}

		// SIP packets re-enter the shared parser/selection path at release time so
		// every buffered message gets its own typed result and sink outcome.
		if packetMetadata == nil {
			if sipIndex >= len(analyses) {
				continue
			}
			analysis := analyses[sipIndex]
			sipIndex++
			if analysis.Stage.Outcome == pipeline.OutcomeAccepted {
				h.orchestrator.Dispatch(analysis)
			}
			continue
		}
		if h.admission != nil {
			resolution := h.tracker.ResolveMediaPacketScoped(pkt, scope)
			if resolution.Status == callregistry.MediaResolved && mediaResolutionKey(resolution) == callID {
				h.admission.RecordAttributedMediaScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime)
				if completeCorrelationPacket(pkt) {
					h.admission.RecordAttributedPacketScope(resolution.CallID, resolution.CorrelationKey, resolution.Lifetime, pkt.Data())
				}
			}
		}

		resolution := h.tracker.ResolveMediaPacketScoped(pkt, scope)
		if resolution.Status != callregistry.MediaResolved || mediaResolutionKey(resolution) != callID {
			continue
		}
		network := pkt.NetworkLayer().NetworkFlow()
		udp := pkt.TransportLayer().(*layers.UDP)
		source := hunterEndpointKey(net.JoinHostPort(network.Src().String(), strconv.Itoa(int(udp.SrcPort))), scope)
		destination := hunterEndpointKey(net.JoinHostPort(network.Dst().String(), strconv.Itoa(int(udp.DstPort))), scope)
		current := h.bufferMgr.MediaSelectionCheck(resolution, source, destination)
		if !current() {
			continue
		}
		local := &pipeline.PacketEnvelope{}
		freezeHunterLocalSelection(local, h.bufferMgr, callID, nil)
		if err := forwardPacketInfoWithSelectionChecks(h.forwarder, capture.PacketInfo{Packet: pkt, Interface: interfaceName, LinkType: linkType}, packetMetadata, nil, h.bufferMgr.MatchedFilterIDsForResolution(resolution, source, destination), nil, current, nil, local.LocalSelection); err != nil {
			logger.Error("Failed to forward buffered UDP packet",
				"call_id", SanitizeCallIDForLogging(rawCallID),
				"error", err)
		}
	}

	logger.Debug("Forwarded buffered UDP packets",
		"call_id", SanitizeCallIDForLogging(rawCallID),
		"packet_count", len(packets))
}

// IdentityInheritanceSuppressed returns the number of media packets that could
// not inherit identity filters because ownership was unresolved or ambiguous.
func (h *UDPPacketHandler) IdentityInheritanceSuppressed() uint64 {
	return h.inheritanceSuppressed.Load()
}

// SetRTPAttributionRecorder binds an additive recorder without replaying prior
// local outcomes. A concurrent binding applies to subsequent recorded outcomes.
func (h *UDPPacketHandler) SetRTPAttributionRecorder(record func(unresolved, ambiguous, suppressed uint64)) {
	h.rtpAttributionMu.Lock()
	h.rtpAttributionRecorder = record
	h.rtpAttributionMu.Unlock()
}

func (h *UDPPacketHandler) recordRTPAttribution(unresolved, ambiguous, suppressed uint64) {
	h.rtpAttributionMu.Lock()
	counterutil.Add(&h.rtpOwnershipUnresolved, unresolved, &h.rtpAttributionSaturated)
	counterutil.Add(&h.rtpOwnershipAmbiguous, ambiguous, &h.rtpAttributionSaturated)
	counterutil.Add(&h.inheritanceSuppressed, suppressed, &h.rtpAttributionSaturated)
	record := h.rtpAttributionRecorder
	h.rtpAttributionMu.Unlock()
	if record != nil {
		record(unresolved, ambiguous, suppressed)
	}
}

// RTPAttributionStats returns a passive, consistent snapshot of local outcomes.
func (h *UDPPacketHandler) RTPAttributionStats() RTPAttributionStats {
	h.rtpAttributionMu.Lock()
	defer h.rtpAttributionMu.Unlock()
	return RTPAttributionStats{
		OwnershipUnresolved:   h.rtpOwnershipUnresolved.Load(),
		OwnershipAmbiguous:    h.rtpOwnershipAmbiguous.Load(),
		InheritanceSuppressed: h.inheritanceSuppressed.Load(),
		CountersSaturated:     h.rtpAttributionSaturated.Load(),
	}
}

// forwardRTPPacket forwards a single RTP packet immediately (call already matched)
func (h *UDPPacketHandler) forwardRTPPacket(callID string, info capture.PacketInfo, layer *layers.UDP, directFilterIDs, inheritedFilterIDs []string, selectionChecks ...func() bool) {
	var current func() bool
	if len(selectionChecks) > 0 {
		current = selectionChecks[0]
	}
	h.forwardRTPPacketWithProof(callID, info, layer, directFilterIDs, inheritedFilterIDs, nil, current)
}

func (h *UDPPacketHandler) forwardRTPPacketWithLocalSelection(callID string, info capture.PacketInfo, layer *layers.UDP, directFilterIDs, inheritedFilterIDs []string, current func() bool, local *pipeline.LocalSelectionProof) {
	h.forwardRTPPacketWithChecks(callID, info, layer, directFilterIDs, inheritedFilterIDs, nil, current, nil, local)
}

func (h *UDPPacketHandler) forwardRTPPacketWithProof(callID string, info capture.PacketInfo, layer *layers.UDP, directFilterIDs, inheritedFilterIDs []string, proof []byte, selectionCurrent func() bool) {
	h.forwardRTPPacketWithProofAndLocal(callID, info, layer, directFilterIDs, inheritedFilterIDs, proof, selectionCurrent, nil)
}

func (h *UDPPacketHandler) forwardRTPPacketWithProofAndLocal(callID string, info capture.PacketInfo, layer *layers.UDP, directFilterIDs, inheritedFilterIDs []string, proof []byte, selectionCurrent func() bool, local *pipeline.LocalSelectionProof) {
	h.forwardRTPPacketWithChecks(callID, info, layer, directFilterIDs, inheritedFilterIDs, proof, nil, selectionCurrent, local)
}

func (h *UDPPacketHandler) forwardRTPPacketWithChecks(callID string, info capture.PacketInfo, layer *layers.UDP, directFilterIDs, inheritedFilterIDs []string, proof []byte, association, selectionCurrent func() bool, local *pipeline.LocalSelectionProof) {
	// Try to extract RTP header for metadata
	var pbMetadata *data.PacketMetadata
	if callID != "" {
		pbMetadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: callID}}
	}

	payload := layer.Payload
	if len(payload) >= 12 && !(payload[1] >= 192 && payload[1] <= 223) { // Minimum RTP header size; RTCP has a different layout.
		// Extract RTP header fields (basic validation)
		version := (payload[0] >> 6) & 0x03
		if version == 2 { // RTP version 2
			payloadType := payload[1] & 0x7F
			sequence := uint32(payload[2])<<8 | uint32(payload[3])
			timestamp := uint32(payload[4])<<24 | uint32(payload[5])<<16 | uint32(payload[6])<<8 | uint32(payload[7])
			ssrc := uint32(payload[8])<<24 | uint32(payload[9])<<16 | uint32(payload[10])<<8 | uint32(payload[11])

			pbMetadata = &data.PacketMetadata{
				// Include RTP metadata for quality calculations
				Rtp: &data.RTPMetadata{
					Ssrc:        ssrc,
					PayloadType: uint32(payloadType),
					Sequence:    sequence,
					Timestamp:   timestamp,
				},
			}
			if callID != "" {
				pbMetadata.Sip = &data.SIPMetadata{CallId: callID}
			}
		}
	}

	// Forward with RTP metadata if available
	if err := forwardPacketInfoWithSelectionChecks(h.forwarder, info, pbMetadata, directFilterIDs, inheritedFilterIDs, proof, association, selectionCurrent, local); err != nil {
		logger.Error("Failed to forward RTP packet",
			"call_id", SanitizeCallIDForLogging(callID),
			"error", err)
	}
}

// completeCorrelationPacket requires an original full frame for exact evidence.
func completeCorrelationPacket(packet gopacket.Packet) bool {
	if packet == nil {
		return false
	}
	info := packet.Metadata().CaptureInfo
	return info.Length == len(packet.Data()) && info.CaptureLength == info.Length
}

// SetCapturePolicies configures independent source policies before capture starts.
func (h *UDPPacketHandler) SetCapturePolicies(p CapturePolicies, resolver RemoteMediaResolver) error {
	return h.capturePolicy.set(p, resolver)
}

func validRemoteMediaPayload(payload []byte) bool {
	if len(payload) < 8 || payload[0]>>6 != 2 {
		return false
	}
	if payload[1] >= 192 && payload[1] <= 223 {
		return true
	}
	return len(payload) >= 12
}

// expireAnalysesCurrent releases pending parse decisions on the same retention
// timeline as their raw buffers. It never samples physical packet timestamps.
func (h *UDPPacketHandler) expireAnalysesCurrent() {
	now := h.tracker.ObservationClock().Now()
	// Detach one key at a time, keeping buffer callbacks outside analysisMu and
	// avoiding a temporary unbounded vector of retained identifiers.
	for {
		h.analysisMu.Lock()
		expired := ""
		found := false
		for id, entries := range h.bufferedSIP {
			if len(entries) == 0 || !now.Before(entries[0].at.Add(h.bufferMgr.maxAge)) {
				for _, entry := range entries {
					entry.result.Discard()
				}
				h.deleteAnalysisKeyLocked(id)
				expired, found = id, true
				break
			}
		}
		h.analysisMu.Unlock()
		if !found {
			return
		}
		h.bufferMgr.DiscardBuffer(expired)
	}
}
