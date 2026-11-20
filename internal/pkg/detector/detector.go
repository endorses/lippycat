package detector

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/entrybudget"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

// Detector is the central protocol detection service
type Detector struct {
	shared             *domainBudget
	observationMu      sync.Mutex
	unclockedAnalysis  bool
	clock              *observationclock.Clock
	sweepMu            sync.Mutex
	sweepStarted       bool
	nextCacheSweep     time.Time
	nextFlowSweep      time.Time
	nextSignatureSweep time.Time

	limits       Limits
	signatures   []signatures.Signature
	portMap      map[uint16]signatures.Signature // Port → signature fast lookup
	cache        *DetectionCache
	flows        *FlowTracker
	mu           sync.RWMutex
	cleanupStop  chan struct{}
	cleanupWG    sync.WaitGroup
	shutdownOnce sync.Once
}

const signatureCleanupInterval = time.Second

// New creates a new protocol detector
func New() *Detector {
	limits, err := ResolveLimits(viper.GetViper())
	if err != nil {
		panic(err)
	}
	d, err := NewWithConfig(limits)
	if err != nil {
		panic(err)
	}
	return d
}

// NewWithConfig validates all limits before allocating or starting maintenance.
// The caller owns Shutdown; subsequent configuration changes do not affect it.
func NewWithConfig(limits Limits) (*Detector, error) {
	return NewWithConfigAndClock(limits, observationclock.NewLive(nil))
}

// NewWithConfigAndClock constructs one owner whose retention users share clock.
func NewWithConfigAndClock(limits Limits, clock *observationclock.Clock) (*Detector, error) {
	return newWithClockBudget(limits, clock, false, nil)
}
func newWithClockBudget(limits Limits, clock *observationclock.Clock, manual bool, budget *domainBudget) (*Detector, error) {
	if clock == nil {
		return nil, errors.New("nil detector observation clock")
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	var flows, cache *entrybudget.Counter
	if budget != nil {
		flows, cache = budget.flows, budget.cache
	}
	d := &Detector{shared: budget,
		clock:       clock,
		limits:      limits,
		signatures:  make([]signatures.Signature, 0),
		portMap:     make(map[uint16]signatures.Signature),
		cache:       newDetectionCacheWithClock(5*time.Minute, limits.MaxCacheEntries, clock, manual, cache),
		flows:       newFlowTrackerWithClock(10*time.Minute, limits.MaxFlows, clock, manual, flows),
		cleanupStop: make(chan struct{}),
	}
	if !manual && !clock.Replay() {
		d.cleanupWG.Add(1)
		go d.cleanupSignatures()
	}
	return d, nil
}

// ObservationClock is shared with detector-owned state helpers; it never controls
// authorization or transport timing.
func (d *Detector) ObservationClock() *observationclock.Clock { return d.clock }

// AdvanceObservation advances replay time even for unclassified records. Bounded
// reclamation supplements inclusive key checks; live owners sample supplied now.
func (d *Detector) AdvanceObservation(observed time.Time) {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.advanceObservation(observed)
}
func (d *Detector) advanceObservation(observed time.Time) {
	if d.clock.Replay() {
		d.clearUnclockedAnalysisLocked()
	}
	now := d.clock.Advance(observed)
	if !d.clock.Replay() {
		return
	}
	d.maintainAt(now)
}

func (d *Detector) maintainAt(now time.Time) {
	d.sweepMu.Lock()
	defer d.sweepMu.Unlock()
	if !d.sweepStarted || !now.Before(d.nextCacheSweep) {
		d.cache.mu.Lock()
		d.cache.cleanupExpiredBatchLocked(now, cacheCleanupBatchSize)
		d.cache.mu.Unlock()
		d.nextCacheSweep = now.Add(cacheCleanupInterval)
	}
	if !d.sweepStarted || !now.Before(d.nextFlowSweep) {
		d.flows.cleanupExpired(now, flowCleanupBatchSize)
		d.nextFlowSweep = now.Add(flowCleanupInterval)
	}
	if !d.sweepStarted || !now.Before(d.nextSignatureSweep) {
		for _, sig := range d.GetSignatures() {
			if sweeper, ok := sig.(interface{ SweepSIPIPPairs() int }); ok {
				sweeper.SweepSIPIPPairs()
			}
		}
		d.nextSignatureSweep = now.Add(signatureCleanupInterval)
	}
	d.sweepStarted = true
}

func (d *Detector) observePacket(packet gopacket.Packet) {
	var observed time.Time
	if packet != nil && packet.Metadata() != nil {
		observed = packet.Metadata().Timestamp
	}
	d.advanceObservation(observed)
}

// Limits returns the detector's immutable effective entry capacities.
func (d *Detector) Limits() Limits { return d.limits }

// cleanupSignatures runs bounded signature maintenance outside packet handling.
func (d *Detector) cleanupSignatures() {
	defer d.cleanupWG.Done()
	ticker := time.NewTicker(signatureCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.cleanupStop:
			return
		case <-ticker.C:
			for _, sig := range d.GetSignatures() {
				select {
				case <-d.cleanupStop:
					return
				default:
				}
				if sweeper, ok := sig.(interface{ SweepSIPIPPairs() int }); ok {
					sweeper.SweepSIPIPPairs()
				}
			}
		}
	}
}

// NewWithLimits is the compatibility bounded factory with default SIP capacity.
// Invalid explicit limits panic; checked callers should use NewWithConfig.
func NewWithLimits(maxCacheEntries, maxFlows int) *Detector {
	limits := DefaultLimits()
	limits.MaxCacheEntries = maxCacheEntries
	limits.MaxFlows = maxFlows
	d, err := NewWithConfig(limits)
	if err != nil {
		panic(err)
	}
	return d
}

// NewDetector is an alias for New() for compatibility
func NewDetector() *Detector {
	return New()
}

// RegisterSignature registers a new protocol signature
func (d *Detector) RegisterSignature(sig signatures.Signature) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if timed, ok := sig.(interface{ SetObservationClock(*observationclock.Clock) }); ok {
		timed.SetObservationClock(d.clock)
	}
	d.signatures = append(d.signatures, sig)

	// Sort signatures by priority (descending)
	sort.Slice(d.signatures, func(i, j int) bool {
		return d.signatures[i].Priority() > d.signatures[j].Priority()
	})

	// Build port → signature mapping for fast lookup
	// This eliminates O(n) linear search through all signatures
	ports := d.getSignaturePorts(sig)
	for _, port := range ports {
		// Only add if port not already mapped (first registered signature wins)
		if _, exists := d.portMap[port]; !exists {
			d.portMap[port] = sig
		}
	}

	logger.Debug("Registered protocol signature",
		"name", sig.Name(),
		"protocols", sig.Protocols(),
		"priority", sig.Priority(),
		"layer", sig.Layer(),
		"ports", ports)
}

// getSignaturePorts returns the well-known ports for a signature
// This centralizes port knowledge that was previously scattered in getPortHint
func (d *Detector) getSignaturePorts(sig signatures.Signature) []uint16 {
	name := sig.Name()
	switch name {
	case "DNS Detector":
		return []uint16{53}
	case "HTTP Detector":
		return []uint16{80, 8080}
	case "TLS/SSL Detector":
		return []uint16{443, 8443}
	case "SSH Detector":
		return []uint16{22}
	case "gRPC/HTTP2 Detector":
		return []uint16{55555}
	case "FTP Detector":
		return []uint16{21, 20} // Control and data
	case "SMTP Detector":
		return []uint16{25, 587}
	case "POP3 Detector":
		return []uint16{110, 995} // POP3 and POP3S
	case "IMAP Detector":
		return []uint16{143, 993} // IMAP and IMAPS
	case "MySQL Detector":
		return []uint16{3306}
	case "PostgreSQL Detector":
		return []uint16{5432}
	case "Redis Detector":
		return []uint16{6379}
	case "MongoDB Detector":
		return []uint16{27017}
	case "SIP Detector":
		return []uint16{5060, 5061} // SIP and SIPS
	case "RTP Detector":
		// RTP uses dynamic ports, no well-known port
		return nil
	case "Telnet Detector":
		return []uint16{23}
	case "SNMP Detector":
		return []uint16{161, 162}
	case "NTP Detector":
		return []uint16{123}
	case "DHCP Detector":
		return []uint16{67, 68}
	default:
		return nil
	}
}

// GetSignatures returns all registered signatures
func (d *Detector) GetSignatures() []signatures.Signature {
	d.mu.RLock()
	defer d.mu.RUnlock()

	// Return a copy to prevent external modification
	sigs := make([]signatures.Signature, len(d.signatures))
	copy(sigs, d.signatures)
	return sigs
}

// Detect performs protocol detection on a packet
func (d *Detector) Detect(packet gopacket.Packet) *signatures.DetectionResult {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.observePacket(packet)
	return d.detect(packet)
}

// DetectScoped isolates physical observation classifications within the same
// configured flow, cache and SIP-pair limits and observation clock. Empty scope preserves
// legacy detection; private scope keys never replace the displayed tuple hash.
func (d *Detector) DetectScoped(scope observationscope.Scope, packet gopacket.Packet) (*signatures.DetectionResult, error) {
	if !scope.Available() {
		return d.Detect(packet), nil
	}
	namespace, err := detectorScopedNamespace(scope)
	if err != nil {
		return nil, err
	}
	return d.detectWithScopedNamespace(namespace, packet), nil
}

// DetectScopedWithEncapsulation keeps immutable source facts and the independently
// checked packet prefix as separate axes. A known source prefix cannot suppress
// VLAN/tunnel facts present in the current analysis packet.
func (d *Detector) DetectScopedWithEncapsulation(scope, checkedPrefix observationscope.Scope, packet gopacket.Packet) (*signatures.DetectionResult, error) {
	if !scope.Available() {
		return nil, observationscope.ErrInvalidScope
	}
	path, known := checkedPrefix.Encapsulation()
	if !known {
		return nil, observationscope.ErrInvalidScope
	}
	canonical, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	if err != nil || canonical != checkedPrefix {
		return nil, observationscope.ErrInvalidScope
	}
	source, err := detectorScopedNamespace(scope)
	if err != nil {
		return nil, err
	}
	key := []byte("checked-detector-scope-v1\x00")
	for _, part := range []string{source, checkedPrefix.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	return d.detectWithScopedNamespace(string(key), packet), nil
}

func detectorScopedNamespace(scope observationscope.Scope) (string, error) {
	var namespace string
	if scope.InputFile() != "" {
		var err error
		namespace, err = observationscope.FileStreamKey(scope)
		if err != nil {
			return "", err
		}
		if index, known := scope.InterfaceIndex(); known {
			// File interface-description IDs already belong to FileStreamKey.
			// A separately supplied physical capture-host index (for example,
			// an SLL2 header) must also separate detector state. Keep display
			// names ignored and the shared file stream projection unchanged.
			key := binary.BigEndian.AppendUint32([]byte("file-detector-physical-interface-v1\x00"), uint32(len(namespace)))
			key = append(key, namespace...)
			key = binary.BigEndian.AppendUint32(key, index)
			namespace = string(key)
		}
	} else {
		_, argumentKnown := scope.FileArgumentIndex()
		_, sectionKnown := scope.FileSectionID()
		_, interfaceKnown := scope.FileInterfaceID()
		if argumentKnown || sectionKnown || interfaceKnown {
			return "", observationscope.ErrInvalidScope
		}
		// Physical live identity intentionally retains the interface even when
		// a separate logical correlation policy groups observation domains.
		namespace = "live-observation-v1\x00" + scope.LocalKey()
	}
	return namespace, nil
}

func (d *Detector) detectWithScopedNamespace(namespace string, packet gopacket.Packet) *signatures.DetectionResult {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.observePacket(packet)
	return d.detectInNamespace(packet, namespace)
}

// DetectObserved uses supplied progress without deriving it from packet time.
func (d *Detector) DetectObserved(at time.Time, known bool, packet gopacket.Packet) *signatures.DetectionResult {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	if known {
		d.advanceObservation(at)
	} else if d.clock.Replay() {
		if d.clock.Known() {
			// Another owner may seed this shared clock without entering this detector.
			// Drop only classifications retained before that progress was available.
			d.clearUnclockedAnalysisLocked()
		} else {
			d.unclockedAnalysis = true
		}
	}
	return d.detect(packet)
}

// detect uses an already selected observation timeline. Scoped callers must not
// let a packet's effective timestamp advance an independently supplied clock.
func (d *Detector) detect(packet gopacket.Packet) *signatures.DetectionResult {
	return d.detectInNamespace(packet, "")
}

func (d *Detector) detectInNamespace(packet gopacket.Packet, namespace string) *signatures.DetectionResult {
	if result := detectRADIUS(packet); result != nil {
		return result
	}
	ctx := d.buildContextInNamespace(packet, namespace)

	// Check cache only for flow/session protocols, not for single-packet protocols
	// This optimization skips cache for DNS, HTTP GET, etc.
	if cached := d.cache.Get(ctx.LookupKey); cached != nil {
		// Only use cache if it was explicitly requested for this protocol
		if cached.CacheStrategy != signatures.CacheNever {
			return cached
		}
	}

	d.mu.RLock()
	sigs := d.signatures
	d.mu.RUnlock()

	// Fast path: Check port-based hints first for well-known ports
	// This avoids checking all signatures when we have a strong hint
	if hint := d.getPortHint(ctx.DstPort); hint != nil {
		if result := hint.Detect(ctx); result != nil && result.Confidence >= signatures.ConfidenceHigh {
			d.cacheAndUpdateFlow(ctx, result)
			return result
		}
	}
	if hint := d.getPortHint(ctx.SrcPort); hint != nil {
		if result := hint.Detect(ctx); result != nil && result.Confidence >= signatures.ConfidenceHigh {
			d.cacheAndUpdateFlow(ctx, result)
			return result
		}
	}

	// Fallback: Try each signature in priority order
	for _, sig := range sigs {
		result := sig.Detect(ctx)
		if result != nil {
			d.cacheAndUpdateFlow(ctx, result)
			return result
		}
	}

	// No protocol detected
	return &signatures.DetectionResult{
		Protocol:      "unknown",
		Confidence:    0.0,
		ShouldCache:   false,
		CacheStrategy: signatures.CacheNever,
	}
}

// cacheAndUpdateFlow handles caching and flow updates
func (d *Detector) cacheAndUpdateFlow(ctx *signatures.DetectionContext, result *signatures.DetectionResult) {
	// Only cache based on strategy
	switch result.CacheStrategy {
	case signatures.CacheFlow, signatures.CacheSession:
		d.cache.Set(ctx.LookupKey, result)
	}

	// Update flow context
	if ctx.Flow != nil {
		ctx.Flow.RecordDetection(result.Protocol, d.clock.Now())
	}
}

// getPortHint returns a signature hint based on well-known port
// Uses O(1) map lookup instead of O(n) linear search
func (d *Detector) getPortHint(port uint16) signatures.Signature {
	d.mu.RLock()
	defer d.mu.RUnlock()

	// Fast O(1) lookup in port map built at registration time
	return d.portMap[port] // Returns nil if port not found
}

// isWellKnownPort checks if a port is a well-known port where protocols
// typically establish after transport-layer handshake (e.g., HTTP, HTTPS, SSH)
func isWellKnownPort(port uint16) bool {
	wellKnownPorts := map[uint16]bool{
		80:    true, // HTTP
		443:   true, // HTTPS
		8080:  true, // HTTP alternate
		8443:  true, // HTTPS alternate
		22:    true, // SSH
		21:    true, // FTP
		25:    true, // SMTP
		110:   true, // POP3
		143:   true, // IMAP
		3306:  true, // MySQL
		5432:  true, // PostgreSQL
		6379:  true, // Redis
		27017: true, // MongoDB
	}
	return wellKnownPorts[port]
}

// DetectWithoutCache performs detection without using or updating cache
func (d *Detector) DetectWithoutCache(packet gopacket.Packet) *signatures.DetectionResult {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.observePacket(packet)
	if result := detectRADIUS(packet); result != nil {
		return result
	}
	ctx := d.buildContext(packet)

	d.mu.RLock()
	sigs := d.signatures
	d.mu.RUnlock()

	for _, sig := range sigs {
		result := sig.Detect(ctx)
		if result != nil {
			return result
		}
	}

	return &signatures.DetectionResult{
		Protocol:    "unknown",
		Confidence:  0.0,
		ShouldCache: false,
	}
}

// buildContext creates a detection context from a packet
func (d *Detector) BuildContext(packet gopacket.Packet) *signatures.DetectionContext {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.observePacket(packet)
	return d.buildContext(packet)
}

func (d *Detector) buildContext(packet gopacket.Packet) *signatures.DetectionContext {
	return d.buildContextInNamespace(packet, "")
}

func (d *Detector) buildContextInNamespace(packet gopacket.Packet, namespace string) *signatures.DetectionContext {
	ctx := &signatures.DetectionContext{
		Packet:    packet,
		Transport: "unknown",
		SrcIP:     "unknown",
		DstIP:     "unknown",
		Context:   context.Background(),
	}

	// Extract network layer info
	if netLayer := packet.NetworkLayer(); netLayer != nil {
		switch net := netLayer.(type) {
		case *layers.IPv4:
			ctx.SrcIP = net.SrcIP.String()
			ctx.DstIP = net.DstIP.String()
		case *layers.IPv6:
			ctx.SrcIP = net.SrcIP.String()
			ctx.DstIP = net.DstIP.String()
		}
	}

	// Extract transport layer info
	if transLayer := packet.TransportLayer(); transLayer != nil {
		switch trans := transLayer.(type) {
		case *layers.TCP:
			ctx.Transport = "TCP"
			ctx.SrcPort = uint16(trans.SrcPort)
			ctx.DstPort = uint16(trans.DstPort)
		case *layers.UDP:
			ctx.Transport = "UDP"
			ctx.SrcPort = uint16(trans.SrcPort)
			ctx.DstPort = uint16(trans.DstPort)
		case *layers.SCTP:
			ctx.Transport = "SCTP"
			ctx.SrcPort = uint16(trans.SrcPort)
			ctx.DstPort = uint16(trans.DstPort)
		}
	}

	// Check for link-layer protocols first (ARP, etc.)
	if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
		ctx.Payload = arpLayer.LayerContents()
	} else if failLayer := packet.Layer(gopacket.LayerTypeDecodeFailure); failLayer != nil {
		// Handle Frame Relay and other encapsulations that gopacket can't decode
		// Look for ARP EtherType (0x0806) and extract ARP data after it
		failData := failLayer.LayerContents()
		for i := 0; i < len(failData)-10; i++ {
			// Check for ARP EtherType
			if failData[i] == 0x08 && failData[i+1] == 0x06 {
				// ARP data starts after EtherType (2 bytes)
				arpStart := i + 2
				if arpStart+8 <= len(failData) {
					// Validate it looks like ARP (reasonable hlen, plen, op)
					hlen := failData[arpStart+4]
					plen := failData[arpStart+5]
					if hlen > 0 && hlen < 20 && plen == 4 {
						ctx.Payload = failData[arpStart:]
						break
					}
				}
			}
		}
	}

	// Check for network-layer protocols (ICMP, etc.)
	if len(ctx.Payload) == 0 {
		if icmpLayer := packet.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
			ctx.Payload = icmpLayer.LayerContents()
		} else if icmpLayer := packet.Layer(layers.LayerTypeICMPv6); icmpLayer != nil {
			ctx.Payload = icmpLayer.LayerContents()
		}
	}

	// Extract application layer payload
	if len(ctx.Payload) == 0 {
		if appLayer := packet.ApplicationLayer(); appLayer != nil {
			// Use LayerContents() instead of Payload() to get the full protocol message
			// including headers. Payload() only returns the body, which breaks detection
			// for protocols like SIP where we need to see the method/headers.
			ctx.Payload = appLayer.LayerContents()
		}
	}

	// If payload is empty and we have a transport layer, try getting payload from there
	// This handles cases where gopacket's protocol parsers consume the payload
	if len(ctx.Payload) == 0 {
		if transLayer := packet.TransportLayer(); transLayer != nil {
			ctx.Payload = transLayer.LayerPayload()
		}
	}

	// For protocols like SIP, gopacket may decode headers but not the message body.
	// When gopacket parses SIP, ApplicationLayer().LayerContents() returns only headers,
	// missing the SDP body. The full message (headers + body) is in TransportLayer.
	// Use the larger payload to ensure we have the complete message for SDP extraction.
	if transLayer := packet.TransportLayer(); transLayer != nil {
		transportPayload := transLayer.LayerPayload()
		if len(transportPayload) > len(ctx.Payload) {
			ctx.Payload = transportPayload
		}
	}

	// Generate flow ID
	ctx.FlowID = generateFlowID(ctx.SrcIP, ctx.DstIP, ctx.SrcPort, ctx.DstPort, ctx.Transport)

	// Private lookup identity never changes the original displayed tuple hash.
	ctx.CorrelationNamespace = namespace
	ctx.LookupKey = signatures.ScopedLookupKey(namespace, ctx.FlowID)
	ctx.Flow = d.flows.getOrCreateScoped(ctx.LookupKey, ctx.FlowID)

	return ctx
}

// generateFlowID creates a deterministic numeric flow ID from connection 5-tuple
// Uses FNV-1a hash for fast, collision-resistant hashing without string allocations
func generateFlowID(srcIP, dstIP string, srcPort, dstPort uint16, transport string) string {
	h := fnv.New64a()

	// Normalize direction (sort IPs and ports) for bidirectional flow matching
	ip1, ip2, port1, port2 := srcIP, dstIP, srcPort, dstPort
	if srcIP > dstIP || (srcIP == dstIP && srcPort > dstPort) {
		ip1, ip2, port1, port2 = dstIP, srcIP, dstPort, srcPort
	}

	// Write to hash (no string concatenation allocations)
	_, _ = h.Write([]byte(ip1))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(ip2))
	_, _ = h.Write([]byte{':'})

	// Write ports as bytes
	_, _ = h.Write([]byte{byte(port1 >> 8), byte(port1)})
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte{byte(port2 >> 8), byte(port2)})
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(transport))

	// Return as string representation of hash (still need string for map key)
	return strconv.FormatUint(h.Sum64(), 16)
}

// GetStats returns detector statistics
func (d *Detector) GetStats() map[string]interface{} {
	sigs := d.GetSignatures()
	stats := map[string]interface{}{
		"signatures_registered": len(sigs),
		"cache_size":            d.cache.Size(),
		"active_flows":          d.flows.Size(),
	}
	for _, sig := range sigs {
		if provider, ok := sig.(interface{ SIPIPPairStats() map[string]interface{} }); ok {
			stats["sip_ip_pairs"] = provider.SIPIPPairStats()
			break
		}
	}
	return stats
}

// ClearCache clears the detection cache
func (d *Detector) ClearCache() {
	d.cache.Clear()
}

// ClearFlows clears flow tracking data
func (d *Detector) ClearFlows() {
	d.flows.Clear()
}

// clearUnclockedAnalysis drops state classified before an observation clock
// was available. Placeholder Go zero must not become a real retention deadline.
func (d *Detector) clearUnclockedAnalysis() {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	d.clearUnclockedAnalysisLocked()
}
func (d *Detector) clearUnclockedAnalysisLocked() {
	if !d.unclockedAnalysis {
		return
	}
	d.cache.Clear()
	d.flows.Clear()
	for _, sig := range d.GetSignatures() {
		if owner, ok := sig.(interface{ ClearSIPIPPairs() }); ok {
			owner.ClearSIPIPPairs()
		}
	}
	d.unclockedAnalysis = false
	d.sweepMu.Lock()
	d.sweepStarted = false
	d.nextCacheSweep, d.nextFlowSweep, d.nextSignatureSweep = time.Time{}, time.Time{}, time.Time{}
	d.sweepMu.Unlock()
}

// ResetReplayAnalysis starts an explicit pass on a drained, independently owned
// replay detector. It retains signatures, limits and cumulative telemetry; no
// live or shared timeline may be rewound through this operation.
func (d *Detector) ResetReplayAnalysis() error {
	if d.clock.Replay() {
		d.observationMu.Lock()
		defer d.observationMu.Unlock()
	}
	if !d.clock.Replay() || d.shared != nil {
		return errors.New("capture analysis reset requires an independent replay detector")
	}
	d.sweepMu.Lock()
	defer d.sweepMu.Unlock()
	d.cache.Clear()
	d.flows.Clear()
	for _, sig := range d.GetSignatures() {
		if owner, ok := sig.(interface{ ClearSIPIPPairs() }); ok {
			owner.ClearSIPIPPairs()
		}
	}
	d.unclockedAnalysis = false
	if err := d.clock.ResetReplay(); err != nil {
		return err
	}
	d.sweepStarted = false
	d.nextCacheSweep, d.nextFlowSweep, d.nextSignatureSweep = time.Time{}, time.Time{}, time.Time{}
	return nil
}

// Shutdown stops all background goroutines and cleans up resources
func (d *Detector) Shutdown() {
	d.shutdownOnce.Do(func() {
		if d.cleanupStop != nil {
			close(d.cleanupStop)
		}
		d.cleanupWG.Wait()
		if d.cache != nil {
			d.cache.Close()
		}
		if d.flows != nil {
			d.flows.Close()
		}
		if d.shared != nil {
			d.cache.Clear()
			d.flows.Clear()
			for _, sig := range d.GetSignatures() {
				if owner, ok := sig.(interface{ ClearSIPIPPairs() }); ok {
					owner.ClearSIPIPPairs()
				}
			}
		}
	})
}

// Helper function
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
