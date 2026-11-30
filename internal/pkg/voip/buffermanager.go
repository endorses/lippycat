package voip

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// BufferManager manages per-call packet buffers
type BufferManager struct {
	observationClock       *observationclock.Clock
	sipRetention           *sipretention.Owner
	retentionClosed        bool
	onSIPRetentionError    func(error)
	selectionRetention     map[string]*sipretention.Lease
	evidenceRetention      map[string]*sipretention.Lease
	registry               *callregistry.Core
	sdpEndpointLimit       int
	sdpAssociationRejected uint64
	sdpParseCounters       sharedsip.SDPParseCounters
	sdpReporter            *sharedsip.SDPDiagnosticReporter
	matchedLifetimes       map[string]callregistry.Lifetime
	buffers                map[string]*CallBuffer // callID -> buffer (temporary until filter decision)
	matchedCalls           map[string]time.Time   // callID -> matchTime (persists after buffer cleanup)
	selectionMatcher       capturepolicy.SelectionProofMatcher
	selectionProofs        map[string]capturepolicy.FilterSelectionProof
	matchedIDs             map[string][]string // callID -> direct filter IDs selecting the call
	mu                     sync.RWMutex
	maxAge                 time.Duration // Max time to buffer before decision
	maxSize                int           // Max packets per buffer
	matchedTTL             time.Duration // How long to remember matched calls (default: 24h)
	janitorCh              chan struct{} // Signal channel for janitor
	stopCh                 chan struct{} // Stop channel
	janitorDone            chan struct{}
	closeOnce              sync.Once
}

// DefaultMatchedTTL is how long to remember matched calls after filter decision.
// This allows BYE messages to be correctly associated with calls even after
// the temporary buffer has been cleaned up. 24 hours covers very long calls.
const DefaultMatchedTTL = 24 * time.Hour

// NewBufferManager creates a new buffer manager
func NewBufferManager(maxAge time.Duration, maxSize int) *BufferManager {
	return NewBufferManagerWithObservationClock(maxAge, maxSize, observationclock.NewLive(nil))
}

// NewBufferManagerWithObservationClock fixes the retention clock before any
// janitor or packet work starts. Packet timestamps and selection authority are
// independent; a nil clock preserves the default live behavior.
func NewBufferManagerWithObservationClock(maxAge time.Duration, maxSize int, clock *observationclock.Clock) *BufferManager {
	if clock == nil {
		clock = observationclock.NewLive(nil)
	}
	bm := &BufferManager{
		observationClock: clock,
		sdpEndpointLimit: DefaultConfig().MaxEndpointsPerCall,
		buffers:          make(map[string]*CallBuffer),
		matchedLifetimes: make(map[string]callregistry.Lifetime),
		matchedCalls:     make(map[string]time.Time),
		matchedIDs:       make(map[string][]string),
		selectionProofs:  make(map[string]capturepolicy.FilterSelectionProof),
		maxAge:           maxAge,
		maxSize:          maxSize,
		matchedTTL:       DefaultMatchedTTL,
		janitorCh:        make(chan struct{}),
		stopCh:           make(chan struct{}),
		janitorDone:      make(chan struct{}),
	}
	bm.sdpReporter = sharedsip.NewSDPDiagnosticReporter(&bm.sdpParseCounters, sharedsip.SDPBufferPath)

	// Replay progress is applied explicitly after source/parser drains; it has
	// no wall ticker or janitor worker. Live retains its existing cleanup cadence.
	if clock.Replay() {
		close(bm.janitorDone)
	} else {
		go bm.janitor()
	}

	return bm
}

// AddSIPPacket records a SIP packet for a call.
//
// It returns true when the call has already been matched, in which case the
// packet is NOT buffered and the caller must write/forward it immediately.
// Buffering only exists to hold packets until the filter decision is made; once
// that decision is "matched", every further packet of the call must flow
// straight through. Gating that on the packet carrying SDP would silently drop
// all non-SDP signalling (100 Trying, 180 Ringing, ACK, BYE, 4xx/5xx).
//
// A nil packet is allowed: callers that have already delivered the packet
// themselves use it to seed the buffer's metadata and RTP ports.
func (bm *BufferManager) AddSIPPacket(callID string, packet gopacket.Packet, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) bool {
	return bm.addSIPPacket(callID, packet, pipeline.SIPResult{}, metadata, interfaceName, linkType)
}

// AddSIPResult records a SIP packet with the typed result from its original
// shared parse. The result is drained with the packet when the call matches.
func (bm *BufferManager) AddSIPResult(callID string, packet gopacket.Packet, result pipeline.SIPResult, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) bool {
	return bm.addSIPPacket(callID, packet, result, metadata, interfaceName, linkType)
}

func (bm *BufferManager) addSIPPacket(callID string, packet gopacket.Packet, result pipeline.SIPResult, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) bool {
	matched, err := bm.AddSIPResultRetained(callID, packet, result, metadata, interfaceName, linkType, nil)
	bm.retentionError(err)
	return matched
}

// AddSIPResultRetained borrows the analysis ownership only until return. A
// buffered entry retains its own reference before its source flow can close.
func (bm *BufferManager) AddSIPResultRetained(callID string, packet gopacket.Packet, result pipeline.SIPResult, metadata *CallMetadata, interfaceName string, linkType layers.LinkType, retained *sipflow.RetainedResult) (bool, error) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	bm.discardStaleMatchLocked(callID)
	alreadyMatched := bm.matchedValidLocked(callID)
	lease, err := bm.reserveBufferState(callID, metadata, interfaceName)
	if err != nil {
		return false, err
	}
	buffer := bm.buffers[callID]
	fresh := buffer == nil
	if fresh {
		buffer = bm.newBuffer(callID)
	}
	if packet != nil && !alreadyMatched {
		if err := buffer.addRetainedSIP(packet, result, retained); err != nil {
			lease.Release()
			if fresh {
				buffer.releaseRetention()
			}
			return false, err
		}
	}
	if fresh {
		bm.buffers[buffer.callID] = buffer
	}
	buffer = bm.installBufferStateLocked(callID, metadata, interfaceName, linkType, lease)
	if alreadyMatched {
		buffer.SetFilterResult(true)
	}
	if metadata != nil && metadata.SDPBody != "" {
		for _, port := range bm.extractScopedSDPEndpoints(metadata.SDPBody, metadata.CorrelationKey) {
			if !buffer.AddRTPPort(port) {
				bm.sdpAssociationRejected++
			}
		}
	}
	if alreadyMatched {
		return true, nil
	}
	return false, nil
}

// CheckFilterWithTypedCallback drains the original typed SIP results and RTP
// packets for a matched call. The callback runs after releasing bm.mu so it can
// safely dispatch through sinks that query call selection state.
func (bm *BufferManager) CheckFilterWithTypedCallback(
	callID string,
	filterFunc func(*CallMetadata) bool,
	onMatch func(string, []BufferedSIPPacket, []gopacket.Packet, *CallMetadata, string, layers.LinkType),
) bool {
	return bm.checkFilterWithOwnedCallback(callID, filterFunc, func(id string, sip []BufferedSIPPacket, rtp []gopacket.Packet, metadata *CallMetadata, iface string, link layers.LinkType, release func()) {
		defer release()
		if onMatch != nil {
			onMatch(id, sip, rtp, metadata, iface, link)
		}
	})
}

// checkFilterWithOwnedCallback transfers the drained packet leases to onMatch.
// The callback can retain them across a detached producer publication.
func (bm *BufferManager) checkFilterWithOwnedCallback(
	callID string,
	filterFunc func(*CallMetadata) bool,
	onMatch func(string, []BufferedSIPPacket, []gopacket.Packet, *CallMetadata, string, layers.LinkType, func()),
) bool {
	bm.mu.Lock()
	bm.expireLocked()
	buffer, exists := bm.buffers[callID]
	if !exists || buffer.GetMetadata() == nil {
		bm.mu.Unlock()
		return false
	}

	metadata := buffer.GetMetadata()
	matched := filterFunc(metadata)
	buffer.SetFilterResult(matched)
	if !matched {
		bm.releaseBufferLocked(callID)
		packetCount := buffer.GetPacketCount()
		bm.mu.Unlock()
		logger.Debug("Call did not match filter, discarding buffer",
			"call_id", bufferCallIDForLogging(buffer), "packet_count", packetCount)
		return false
	}

	if err := bm.ensureSelectionRetentionLocked(callID); err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		return false
	}
	sip, rtp, release, err := buffer.drainRetainedTypedPackets()
	if err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		return false
	}
	bm.recordMatchLocked(callID)
	interfaceName, linkType := buffer.GetInterfaceName(), buffer.GetLinkType()
	bm.mu.Unlock()

	logger.Info("Call matched filter, invoking typed callback",
		"call_id", bufferCallIDForLogging(buffer), "packet_count", len(sip)+len(rtp),
		"from", metadata.From, "to", metadata.To)
	onMatch(callID, sip, rtp, metadata, interfaceName, linkType, release)
	return true
}

// AddRTPPacket adds an RTP packet to the buffer if call is being tracked
// Returns true if packet should be forwarded immediately (call already matched)
func (bm *BufferManager) AddRTPPacket(callID string, port string, packet gopacket.Packet) bool {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.expireLocked()
	buffer := bm.buffers[callID]
	if buffer == nil || !buffer.IsRTPPort(port) {
		return false
	}
	if buffer.IsFilterChecked() && buffer.IsMatched() && bm.matchedValidLocked(callID) {
		return true
	}
	if err := buffer.addRetainedRTP(packet); err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		bm.mu.Lock()
	}
	return false
}

// AddRTPPacketForEndpoints buffers only exact endpoint matches in current state.
func (bm *BufferManager) AddRTPPacketForEndpoints(callID, sourceEndpoint, destinationEndpoint string, packet gopacket.Packet) (forward, accepted bool) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.expireLocked()
	buffer := bm.buffers[callID]
	if buffer == nil || (!buffer.IsRTPPort(sourceEndpoint) && !buffer.IsRTPPort(destinationEndpoint)) {
		return false, false
	}
	if buffer.IsFilterChecked() && buffer.IsMatched() && bm.matchedValidLocked(callID) {
		return true, true
	}
	if err := buffer.addRetainedRTP(packet); err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		bm.mu.Lock()
		return false, false
	}
	return false, true
}

// GetCallIDForRTPPort is retained for non-authoritative diagnostics. Its
// map-order result must not be used for filtering or packet attribution.
func (bm *BufferManager) GetCallIDForRTPPort(port string) (string, bool) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()

	for callID, buffer := range bm.buffers {
		if buffer.IsRTPPort(port) {
			return callID, true
		}
	}
	return "", false
}

// CheckFilter evaluates filter and returns decision + buffered packets if matched
func (bm *BufferManager) CheckFilter(callID string, filterFunc func(*CallMetadata) bool) (matched bool, packets []gopacket.Packet) {
	if bm.sipRetention != nil {
		bm.retentionError(fmt.Errorf("bounded SIP CheckFilter requires callback ownership: %w", sipflow.ErrRetentionContract))
		return false, nil
	}
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()

	buffer, exists := bm.buffers[callID]
	if !exists || buffer.GetMetadata() == nil {
		return false, nil
	}

	// Check filter
	matched = filterFunc(buffer.GetMetadata())
	buffer.SetFilterResult(matched)

	if matched {
		// Record in matchedCalls so BYE can be processed even after buffer cleanup
		bm.recordMatchLocked(callID)

		// Hand over all buffered packets and empty the buffer, so a later
		// filter check for the same call cannot re-emit them.
		packets = buffer.DrainPackets()
		logger.Info("Call matched filter, flushing buffer",
			"call_id", bufferCallIDForLogging(buffer),
			"packet_count", len(packets),
			"from", buffer.GetMetadata().From,
			"to", buffer.GetMetadata().To)
	} else {
		// Discard buffer
		bm.releaseBufferLocked(callID)
		logger.Debug("Call did not match filter, discarding buffer",
			"call_id", bufferCallIDForLogging(buffer),
			"packet_count", buffer.GetPacketCount())
	}

	return matched, packets
}

// CheckFilterWithCallback evaluates filter and calls callback for each packet if matched
// This allows different handling strategies (file write, gRPC forward, etc.)
func (bm *BufferManager) CheckFilterWithCallback(
	callID string,
	filterFunc func(*CallMetadata) bool,
	onMatch func(string, []gopacket.Packet, *CallMetadata, string, layers.LinkType),
) bool {
	return bm.CheckFilterWithTypedCallback(callID, filterFunc, func(id string, sip []BufferedSIPPacket, rtp []gopacket.Packet, metadata *CallMetadata, iface string, link layers.LinkType) {
		cost := uint64(len(sip)+len(rtp))*uint64(unsafe.Sizeof(gopacket.Packet(nil))) + uint64(unsafe.Sizeof(CallMetadata{})) + uint64(len(metadata.MediaPorts))*4
		lease, err := bm.sipRetention.TryReserve(0, cost)
		if err != nil {
			bm.retentionError(err)
			return
		}
		defer lease.Release()
		packets := make([]gopacket.Packet, 0, len(sip)+len(rtp))
		for _, entry := range sip {
			packets = append(packets, entry.Packet)
		}
		packets = append(packets, rtp...)
		copied := *metadata
		copied.MediaPorts = append([]uint32(nil), metadata.MediaPorts...)
		if onMatch != nil {
			onMatch(id, packets, &copied, iface, link)
		}
	})
}

// MarkCallMatched records a call as matched without buffering a packet.
//
// TCP paths deliver each SIP message as the reassembler completes it, so they
// have nothing to flush — but the call must still be remembered as matched, or
// later in-dialog messages (ACK, BYE, responses) and the call's RTP would be
// re-evaluated on their own headers and dropped when they carry no identity the
// filter matches.
func (bm *BufferManager) MarkCallMatched(callID string, metadata *CallMetadata, interfaceName string, linkType layers.LinkType) {
	err := bm.markCallMatched(callID, metadata, interfaceName, linkType, nil)
	bm.retentionError(err)
}
func (bm *BufferManager) markCallMatched(callID string, metadata *CallMetadata, interfaceName string, linkType layers.LinkType, borrowed *sipretention.Lease) error {
	var lease *sipretention.Lease
	var err error
	bm.mu.Lock()
	bm.expireLocked()
	bm.discardStaleMatchLocked(callID)
	defer bm.mu.Unlock()
	if borrowed != nil {
		lease, err = borrowed.Retain()
	} else {
		lease, err = bm.reserveBufferState(callID, metadata, interfaceName)
	}
	if err != nil {
		return err
	}
	if err := bm.ensureSelectionRetentionLocked(callID); err != nil {
		lease.Release()
		return err
	}
	buffer := bm.installBufferStateLocked(callID, metadata, interfaceName, linkType, lease)
	if metadata != nil && metadata.SDPBody != "" {
		for _, port := range bm.extractScopedSDPEndpoints(metadata.SDPBody, metadata.CorrelationKey) {
			if !buffer.AddRTPPort(port) {
				bm.sdpAssociationRejected++
			}
		}
	}
	buffer.SetFilterResult(true)
	bm.recordMatchLocked(callID)
	return nil
}

// IsCallMatched checks if a call has been evaluated and matched the filter.
// The persistent decision is authoritative; a retained packet buffer cannot
// extend selection after expiry or registry retirement.
func (bm *BufferManager) IsCallMatched(callID string) bool {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()

	return bm.matchedValidLocked(callID)
}

// StoreMatchedFilterIDs retains the direct filter evidence that selected one
// call. Media may inherit only this call-scoped snapshot after authoritative
// endpoint resolution.
func (bm *BufferManager) StoreMatchedFilterIDs(callID string, filterIDs []string) {
	if callID == "" || len(filterIDs) == 0 {
		return
	}
	bm.mu.Lock()
	bm.expireLocked()
	bm.discardStaleMatchLocked(callID)
	lease, err := bm.reserveEvidenceLocked(callID, filterIDs, nil)
	if err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		return
	}
	previous := bm.evidenceRetention[callID]
	combined := append(append([]string(nil), bm.matchedIDs[callID]...), filterIDs...)
	bm.matchedIDs[strings.Clone(callID)] = stableFilterIDs(combined)
	if bm.sipRetention != nil {
		bm.evidenceRetention[strings.Clone(callID)] = lease
	}
	previous.Release()
	bm.mu.Unlock()
}

// MatchedFilterIDs returns a copy of the direct IDs that selected callID.
func (bm *BufferManager) MatchedFilterIDs(callID string) []string {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	if _, matched := bm.matchedCalls[callID]; (matched && !bm.matchedValidLocked(callID)) || bm.retiredCallOwnerLocked(callID) {
		return nil
	}
	return bm.currentFilterIDsLocked(callID)
}

// An unfinished call can already own SIP evidence before its first SDP match.
// A later call under the same key must not read or merge that earlier evidence.
func (bm *BufferManager) retiredCallOwnerLocked(callID string) bool {
	if bm.registry == nil {
		return false
	}
	owner := bm.matchedLifetimes[callID]
	if buffer := bm.buffers[callID]; owner == (callregistry.Lifetime{}) && buffer != nil {
		owner = buffer.pendingOwner
	}
	if owner == (callregistry.Lifetime{}) {
		return false
	}
	call, ok := bm.registry.Call(callID)
	return !ok || call.Lifetime != owner
}

func stableFilterIDs(filterIDs []string) []string {
	result := make([]string, 0, len(filterIDs))
	seen := make(map[string]struct{}, len(filterIDs))
	for _, id := range filterIDs {
		if id == "" {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, strings.Clone(id))
	}
	return result
}

// DiscardBuffer removes a buffer without flushing
func (bm *BufferManager) DiscardBuffer(callID string) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	bm.releaseBufferLocked(callID)
	if _, matched := bm.matchedCalls[callID]; !matched {
		delete(bm.matchedIDs, callID)
		delete(bm.selectionProofs, callID)
		bm.releaseSelectionLocked(callID)
	}
}

// GetBufferCount returns the number of active buffers
func (bm *BufferManager) GetBufferCount() int {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	return len(bm.buffers)
}

// janitor periodically cleans up old buffers
func (bm *BufferManager) janitor() {
	defer close(bm.janitorDone)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			bm.cleanupOldBuffers()
			bm.sdpReporter.Report(time.Now())
		case <-bm.stopCh:
			return
		}
	}
}

// cleanupOldBuffers removes buffers that are too old or too large,
// and cleans up old entries from the matchedCalls map.
func (bm *BufferManager) cleanupOldBuffers() {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	bm.expireLocked()
}

func (bm *BufferManager) expireLocked() { bm.cleanupOldBuffersLocked(bm.observationClock.Now()) }

func (bm *BufferManager) cleanupOldBuffersLocked(now time.Time) {
	// Clean up old buffers (temporary packet storage before filter decision)
	for callID, buffer := range bm.buffers {
		buffer.mu.RLock()
		created := buffer.createdAt
		buffer.mu.RUnlock()
		age := now.Sub(created)
		packetCount := buffer.GetPacketCount()

		// Check age
		if !now.Before(created.Add(bm.maxAge)) {
			logger.Warn("Discarding buffer due to age",
				"call_id", bufferCallIDForLogging(buffer),
				"age_seconds", int(age.Seconds()),
				"packet_count", packetCount)
			bm.releaseBufferLocked(callID)
			if _, matched := bm.matchedCalls[callID]; !matched {
				delete(bm.matchedIDs, callID)
				delete(bm.selectionProofs, callID)
				bm.releaseSelectionLocked(callID)
			}
			continue
		}

		// Check size
		if packetCount > bm.maxSize {
			logger.Warn("Discarding buffer due to size",
				"call_id", bufferCallIDForLogging(buffer),
				"packet_count", packetCount,
				"max_size", bm.maxSize)
			bm.releaseBufferLocked(callID)
			if _, matched := bm.matchedCalls[callID]; !matched {
				delete(bm.matchedIDs, callID)
				delete(bm.selectionProofs, callID)
				bm.releaseSelectionLocked(callID)
			}
		}
	}

	// Clean up old matchedCalls entries (persistent call tracking)
	for callID, matchTime := range bm.matchedCalls {
		if !now.Before(matchTime.Add(bm.matchedTTL)) {
			logger.Debug("Removing expired matched call entry",
				"age_hours", int(now.Sub(matchTime).Hours()))
			delete(bm.matchedCalls, callID)
			delete(bm.matchedLifetimes, callID)
			delete(bm.matchedIDs, callID)
			delete(bm.selectionProofs, callID)
			bm.releaseSelectionLocked(callID)
			bm.releaseBufferLocked(callID)
		}
	}
}

// Close stops the buffer manager
// Safe to call multiple times (idempotent)
func (bm *BufferManager) Close() {
	bm.closeOnce.Do(func() {
		close(bm.stopCh)
		<-bm.janitorDone
		bm.sdpReporter.Flush()
		bm.mu.Lock()
		bm.retentionClosed = true
		for callID := range bm.buffers {
			bm.releaseBufferLocked(callID)
		}
		for callID := range bm.selectionRetention {
			bm.releaseSelectionLocked(callID)
		}
		for callID := range bm.evidenceRetention {
			bm.releaseSelectionLocked(callID)
		}
		clear(bm.matchedCalls)
		clear(bm.matchedLifetimes)
		clear(bm.matchedIDs)
		clear(bm.selectionProofs)
		bm.mu.Unlock()
	})
}

// extractRTPPortsFromSDP extracts RTP ports and IP:PORT endpoints from SDP body
// Returns exact IP:PORT endpoints. Port-only ownership is not authoritative.
func extractRTPPortsFromSDP(sdp string) []string {
	return extractAllRTPEndpoints(sdp)
}

// extractSDPEndpoints is called with bm.mu held. Exact endpoint keys precede
// legacy port diagnostics, so diagnostics never displace an attributable key.
func (bm *BufferManager) extractSDPEndpoints(body string) []string {
	parsed := sharedsip.ParseSDPResult(body, bm.sdpEndpointLimit)
	bm.sdpParseCounters.Observe(parsed)
	return legacySDPEndpointKeys(body, parsed, bm.sdpEndpointLimit)
}

// SDPParseStats reports sanitized aggregate parsing diagnostics for this manager.
func (bm *BufferManager) SDPParseStats() sharedsip.SDPParseStats {
	return bm.sdpParseCounters.Snapshot()
}

// SDPAssociationRejected counts bounded per-call diagnostic keys rejected after
// earlier SDP observations filled the configured association budget.
func (bm *BufferManager) SDPAssociationRejected() uint64 {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	return bm.sdpAssociationRejected
}

// BindRegistry binds the manager once at handler construction, before packet
// processing. The registry remains the sole owner of endpoint and call identity.
func (bm *BufferManager) BindRegistry(registry *callregistry.Core, endpointLimits ...int) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if bm.registry == registry {
		return
	}
	if bm.registry != nil {
		panic("buffer manager cannot change call registry")
	}
	bm.registry = registry
	if len(endpointLimits) > 0 && endpointLimits[0] > 0 {
		bm.sdpEndpointLimit = endpointLimits[0]
	}
	for callID := range bm.matchedCalls {
		if call, ok := registry.Call(callID); ok {
			bm.matchedLifetimes[callID] = call.Lifetime
		}
	}
}
func (bm *BufferManager) recordMatchLocked(callID string) {
	bm.matchedCalls[callID] = bm.observationClock.Now()
	if bm.registry != nil {
		if call, ok := bm.registry.Call(callID); ok {
			bm.matchedLifetimes[callID] = call.Lifetime
		} else {
			delete(bm.matchedLifetimes, callID)
		}
	}
}

// bindMatchedLifetime finishes a buffered decision whose first selected SIP
// observation creates the registry call. It never renews selection or transfers
// an existing decision to a reused Call-ID.
func (bm *BufferManager) bindMatchedLifetime(callID string) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	if bm.registry == nil {
		return
	}
	at, matched := bm.matchedCalls[callID]
	if !matched || !bm.observationClock.Now().Before(at.Add(bm.matchedTTL)) {
		return
	}
	if _, bound := bm.matchedLifetimes[callID]; bound {
		return
	}
	if call, ok := bm.registry.Call(callID); ok {
		bm.matchedLifetimes[callID] = call.Lifetime
	}
}
func (bm *BufferManager) matchedValidLocked(callID string) bool {
	at, ok := bm.matchedCalls[callID]
	if !ok || !bm.observationClock.Now().Before(at.Add(bm.matchedTTL)) || !bm.selectionCurrentLocked(callID) {
		return false
	}
	if bm.registry == nil {
		return true
	}
	call, ok := bm.registry.Call(callID)
	return ok && call.Lifetime == bm.matchedLifetimes[callID]
}
func (bm *BufferManager) discardStaleMatchLocked(callID string) {
	if _, ok := bm.matchedCalls[callID]; (ok && !bm.matchedValidLocked(callID)) || bm.retiredCallOwnerLocked(callID) {
		delete(bm.matchedCalls, callID)
		delete(bm.matchedLifetimes, callID)
		delete(bm.matchedIDs, callID)
		delete(bm.selectionProofs, callID)
		bm.releaseSelectionLocked(callID)
		bm.releaseBufferLocked(callID)
	}
}

// MatchedFilterIDsForResolution revalidates the captured lifetime and exact
// endpoint ownership before returning identity provenance for media.
func (bm *BufferManager) MatchedFilterIDsForResolution(resolution callregistry.MediaResolution, source, destination string) []string {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	if !bm.currentResolutionLocked(resolution, source, destination) || !bm.matchedValidLocked(mediaResolutionKey(resolution)) {
		return nil
	}
	return bm.currentFilterIDsLocked(mediaResolutionKey(resolution))
}
func (bm *BufferManager) currentResolutionLocked(resolution callregistry.MediaResolution, source, destination string) bool {
	if bm.registry == nil || resolution.Status != callregistry.MediaResolved {
		return false
	}
	current := bm.registry.ResolveMediaEndpoints(source, destination)
	return current.Status == callregistry.MediaResolved && mediaResolutionKey(current) == mediaResolutionKey(resolution) && current.Lifetime == resolution.Lifetime
}

// AddResolvedRTPPacket preserves matched forwarding after temporary packet
// storage expires. No packet payloads or endpoint copies are retained for this
// path: the live registry and the original selection lifetime authorize it.
func (bm *BufferManager) AddResolvedRTPPacket(resolution callregistry.MediaResolution, source, destination string, packet gopacket.Packet) (forward, accepted bool, filterIDs []string) {
	return bm.addResolvedRTPObservation(resolution, source, destination, capture.PacketInfo{Packet: packet}, false)
}

func (bm *BufferManager) addResolvedRTPObservation(resolution callregistry.MediaResolution, source, destination string, info capture.PacketInfo, pinLiveSelection bool) (forward, accepted bool, filterIDs []string) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	if !bm.currentResolutionLocked(resolution, source, destination) {
		return false, false, nil
	}
	if bm.matchedValidLocked(mediaResolutionKey(resolution)) {
		return true, true, bm.currentFilterIDsLocked(mediaResolutionKey(resolution))
	}
	// An expired or revoked match must not fall back to a stale matched buffer.
	if _, matched := bm.matchedCalls[mediaResolutionKey(resolution)]; matched {
		return false, false, nil
	}
	buffer := bm.buffers[mediaResolutionKey(resolution)]
	if buffer == nil || (!buffer.IsRTPPort(source) && !buffer.IsRTPPort(destination)) {
		return false, false, nil
	}
	var live *retainedLiveRTPPacket
	if pinLiveSelection && info.Provenance == nil {
		if buffer.pendingOwner != resolution.Lifetime {
			return false, false, nil
		}
		live = &retainedLiveRTPPacket{
			Packet: info.Packet, resolution: resolution, generation: capture.CapturePolicyGeneration(info.Packet),
			proof: bm.selectionProofs[mediaResolutionKey(resolution)],
		}
	}
	if err := buffer.addRetainedRTPObservation(info, resolution, live); err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		bm.mu.Lock()
		return false, false, nil
	}
	return false, true, nil
}

// SetSelectionProofMatcher installs startup-only semantic selection validation.
func (bm *BufferManager) SetSelectionProofMatcher(filter any) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.selectionMatcher, _ = filter.(capturepolicy.SelectionProofMatcher)
}
func (bm *BufferManager) StoreMatchedSelection(callID string, ids []string, proof capturepolicy.FilterSelectionProof) {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	bm.discardStaleMatchLocked(callID)
	lease, err := bm.reserveEvidenceLocked(callID, ids, proof)
	if err != nil {
		bm.mu.Unlock()
		bm.retentionError(err)
		bm.mu.Lock()
		return
	}
	previous := bm.evidenceRetention[callID]
	if bm.sipRetention != nil {
		bm.evidenceRetention[strings.Clone(callID)] = lease
	}
	defer previous.Release()
	if bm.selectionMatcher != nil {
		merged := make(capturepolicy.FilterSelectionProof)
		for id, fingerprint := range bm.selectionProofs[callID] {
			if valid, _ := bm.selectionMatcher.CurrentSelection(capturepolicy.FilterSelectionProof{id: fingerprint}); valid {
				merged[strings.Clone(id)] = fingerprint
			}
		}
		for id, fingerprint := range proof {
			merged[strings.Clone(id)] = fingerprint
		}
		bm.selectionProofs[callID] = merged
	}
	bm.matchedIDs[callID] = stableFilterIDs(append(append([]string(nil), bm.matchedIDs[callID]...), ids...))
}
func (bm *BufferManager) selectionCurrentLocked(callID string) bool {
	if bm.selectionMatcher == nil {
		return true
	}
	valid, _ := bm.selectionMatcher.CurrentSelection(bm.selectionProofs[callID])
	return valid
}
func (bm *BufferManager) SelectionProofCurrent(callID string) bool {
	bm.mu.Lock()
	bm.expireLocked()
	defer bm.mu.Unlock()
	return !bm.retiredCallOwnerLocked(callID) && bm.selectionCurrentLocked(callID)
}

// SIPSelectionCheck freezes inherited selection definitions and call lifetime
// before content buffering. Re-selecting a reused Call-ID cannot authorize the
// earlier bytes under a replacement proof.
func (bm *BufferManager) SIPSelectionCheck(callID string) func() bool {
	bm.mu.Lock()
	bm.expireLocked()
	proof := capturepolicy.MergeProofs(nil, bm.selectionProofs[callID])
	registry := bm.registry
	var original callregistry.Call
	var exists bool
	if registry != nil {
		original, exists = registry.Call(callID)
	}
	bm.mu.Unlock()
	return func() bool {
		bm.mu.Lock()
		bm.expireLocked()
		defer bm.mu.Unlock()
		if !exists || bm.registry != registry || !bm.matchedValidLocked(callID) {
			return false
		}
		current, ok := registry.Call(callID)
		if !ok || current.Lifetime != original.Lifetime {
			return false
		}
		if bm.selectionMatcher != nil {
			valid, _ := bm.selectionMatcher.CurrentSelection(proof)
			return valid
		}
		return true
	}
}
func (bm *BufferManager) currentFilterIDsLocked(callID string) []string {
	if bm.selectionMatcher != nil {
		_, ids := bm.selectionMatcher.CurrentSelection(bm.selectionProofs[callID])
		return ids
	}
	return append([]string(nil), bm.matchedIDs[callID]...)
}

// MediaSelectionCheck freezes the selected definitions and call lifetime for an
// asynchronous media release. A subsequent re-selection cannot bless old bytes.
func (bm *BufferManager) MediaSelectionCheck(resolution callregistry.MediaResolution, source, destination string) func() bool {
	bm.mu.Lock()
	bm.expireLocked()
	proof := capturepolicy.MergeProofs(nil, bm.selectionProofs[mediaResolutionKey(resolution)])
	bm.mu.Unlock()
	return bm.mediaSelectionCheck(resolution, source, destination, proof)
}

func (bm *BufferManager) mediaSelectionCheck(resolution callregistry.MediaResolution, source, destination string, proof capturepolicy.FilterSelectionProof) func() bool {
	return func() bool {
		bm.mu.Lock()
		bm.expireLocked()
		defer bm.mu.Unlock()
		if !bm.currentResolutionLocked(resolution, source, destination) || !bm.matchedValidLocked(mediaResolutionKey(resolution)) {
			return false
		}
		if bm.selectionMatcher != nil {
			valid, _ := bm.selectionMatcher.CurrentSelection(proof)
			return valid
		}
		return true
	}
}

// AdvanceObservation applies ordered source progress before lookup or refresh.
// Live clocks sample their injected now; replay clocks retain their high-water.
func (bm *BufferManager) AdvanceObservation(at time.Time) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.cleanupOldBuffersLocked(bm.observationClock.Advance(at))
}

// ExpireCurrent applies existing progress without advancing replay from a timer.
func (bm *BufferManager) ExpireCurrent() { bm.cleanupOldBuffers() }

// Buffer metadata carries the public SIP identity independently of private keys.
func bufferCallIDForLogging(buffer *CallBuffer) string {
	if metadata := buffer.GetMetadata(); metadata != nil {
		return SanitizeCallIDForLogging(metadata.CallID)
	}
	return ""
}
