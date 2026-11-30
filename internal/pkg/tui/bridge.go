//go:build tui || all

package tui

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// timeRingBuffer is a fixed-size circular buffer for storing timestamps.
// Used for rolling window rate calculation with O(1) operations and fixed memory.
type timeRingBuffer struct {
	data     []time.Time
	capacity int
	head     int // Next write position
	count    int // Number of valid entries
}

// newTimeRingBuffer creates a ring buffer with the given capacity.
func newTimeRingBuffer(capacity int) *timeRingBuffer {
	return &timeRingBuffer{
		data:     make([]time.Time, capacity),
		capacity: capacity,
	}
}

// push adds a timestamp to the buffer, overwriting oldest if full.
func (rb *timeRingBuffer) push(t time.Time) {
	rb.data[rb.head] = t
	rb.head = (rb.head + 1) % rb.capacity
	if rb.count < rb.capacity {
		rb.count++
	}
}

// trimBefore removes all entries before the cutoff time.
// Returns the number of valid entries remaining.
func (rb *timeRingBuffer) trimBefore(cutoff time.Time) int {
	if rb.count == 0 {
		return 0
	}

	// Find how many entries from the tail are before cutoff
	trimCount := 0
	for trimCount < rb.count {
		// Calculate tail position
		tailIdx := (rb.head - rb.count + trimCount + rb.capacity) % rb.capacity
		if !rb.data[tailIdx].Before(cutoff) {
			break
		}
		trimCount++
	}

	rb.count -= trimCount
	return rb.count
}

// oldest returns the oldest timestamp in the buffer, or zero time if empty.
func (rb *timeRingBuffer) oldest() time.Time {
	if rb.count == 0 {
		return time.Time{}
	}
	tailIdx := (rb.head - rb.count + rb.capacity) % rb.capacity
	return rb.data[tailIdx]
}

// len returns the number of valid entries.
func (rb *timeRingBuffer) len() int {
	return rb.count
}

var (
	// VoIP mode flag - controls whether TCP reassembly is active
	// Only when VoIP protocol is selected should TCP be reassembled for SIP
	// This mirrors the behavior of `lc hunt` vs `lc hunt voip`
	voipModeEnabled int32 // atomic: 0 = disabled, 1 = enabled

	// String interning for protocol names (reduce memory footprint)
	protocolStrings = map[string]string{
		"TCP":       "TCP",
		"UDP":       "UDP",
		"SIP":       "SIP",
		"RTP":       "RTP",
		"DNS":       "DNS",
		"HTTP":      "HTTP",
		"HTTPS":     "HTTPS",
		"TLS":       "TLS",
		"SSL":       "SSL",
		"ICMP":      "ICMP",
		"ICMPv6":    "ICMPv6",
		"IGMP":      "IGMP",
		"ARP":       "ARP",
		"LLC":       "LLC",
		"LLDP":      "LLDP",
		"CDP":       "CDP",
		"802.1Q":    "802.1Q",
		"802.1X":    "802.1X",
		"OpenVPN":   "OpenVPN",
		"WireGuard": "WireGuard",
		"L2TP":      "L2TP",
		"PPTP":      "PPTP",
		"IKEv2":     "IKEv2",
		"IKEv1":     "IKEv1",
		"IKE":       "IKE",
		"Unknown":   "Unknown",
		"unknown":   "unknown",
	}
	protocolMu sync.RWMutex

	// TCP SIP flow cache for TCP reassembly-based detection
	// Flows are marked as SIP when the TCP reassembly handler detects complete SIP messages
	tcpSIPFlowCache   = make(map[string]tcpSIPFlowEntry)
	tcpSIPFlowCacheMu sync.RWMutex
)

// internProtocol returns an interned protocol string to reduce allocations
func internProtocol(protocol string) string {
	protocolMu.RLock()
	if interned, ok := protocolStrings[protocol]; ok {
		protocolMu.RUnlock()
		return interned
	}
	protocolMu.RUnlock()

	// Not found - add it (rare)
	protocolMu.Lock()
	// Check again in case another goroutine added it
	if interned, ok := protocolStrings[protocol]; ok {
		protocolMu.Unlock()
		return interned
	}
	// Limit pool size to prevent unbounded growth
	if len(protocolStrings) < 100 {
		protocolStrings[protocol] = protocol
	}
	protocolMu.Unlock()
	return protocol
}

// isSIPPacket performs fast SIP detection on a raw packet.
// Used to prioritize SIP packets over RTP in sampling decisions.
// SIP packets are critical for call setup - losing a SIP INVITE causes
// subsequent RTP to appear as "RTP-only" calls.
func isSIPPacket(pkt gopacket.Packet) bool {
	if transLayer := pkt.TransportLayer(); transLayer != nil {
		switch trans := transLayer.(type) {
		case *layers.TCP:
			return isSIPBytes(trans.LayerPayload())
		case *layers.UDP:
			return isSIPBytes(trans.LayerPayload())
		}
	}
	return false
}

// isSIPBytes performs fast SIP detection using SIMD-optimized byte comparison
// This is used in the fast conversion path to avoid full protocol detection overhead
func isSIPBytes(payload []byte) bool {
	line := payload
	if newline := strings.IndexByte(string(line), '\n'); newline >= 0 {
		line = line[:newline]
	}
	return sharedsip.IsStartLine(string(line))
}

// tcpSIPFlowEntry tracks a TCP flow that has been identified as SIP
type tcpSIPFlowEntry struct {
	lastSeen time.Time
}

// tcpSIPFlowCacheMaxAge is the maximum age for flow cache entries
const tcpSIPFlowCacheMaxAge = 5 * time.Minute

// tcpSIPFlowCacheMaxSize limits cache size to prevent unbounded growth
const tcpSIPFlowCacheMaxSize = 10000

// getTCPFlowKey generates a flow key from packet 5-tuple (src/dst IP:port + protocol)
// Uses a symmetric key so both directions of the flow map to the same entry
func getTCPFlowKey(srcIP, dstIP, srcPort, dstPort string) string {
	// Sort to make key symmetric (same key for both directions)
	if srcIP < dstIP || (srcIP == dstIP && srcPort < dstPort) {
		return srcIP + ":" + srcPort + "-" + dstIP + ":" + dstPort
	}
	return dstIP + ":" + dstPort + "-" + srcIP + ":" + srcPort
}

// isTCPSIPFlow checks if a TCP flow is cached as SIP
func isTCPSIPFlow(flowKey string) bool {
	atomic.AddInt64(&bridgeStats.TCPSIPFlowLookups, 1)

	tcpSIPFlowCacheMu.RLock()
	entry, ok := tcpSIPFlowCache[flowKey]
	tcpSIPFlowCacheMu.RUnlock()

	if !ok {
		return false
	}

	// Check if entry is still valid
	if time.Since(entry.lastSeen) > tcpSIPFlowCacheMaxAge {
		// Entry expired, remove it
		tcpSIPFlowCacheMu.Lock()
		delete(tcpSIPFlowCache, flowKey)
		tcpSIPFlowCacheMu.Unlock()
		return false
	}

	atomic.AddInt64(&bridgeStats.TCPSIPFlowHits, 1)
	return true
}

// incrementSIPMessagesDetected increments the SIP messages detected counter
func incrementSIPMessagesDetected() {
	atomic.AddInt64(&bridgeStats.SIPMessagesDetected, 1)
}

// markTCPSIPFlow marks a TCP flow as SIP in the cache
func markTCPSIPFlow(flowKey string) {
	atomic.AddInt64(&bridgeStats.TCPSIPFlowsMarked, 1)

	tcpSIPFlowCacheMu.Lock()
	defer tcpSIPFlowCacheMu.Unlock()

	// Cleanup old entries if cache is too large
	if len(tcpSIPFlowCache) >= tcpSIPFlowCacheMaxSize {
		now := time.Now()
		for k, v := range tcpSIPFlowCache {
			if now.Sub(v.lastSeen) > tcpSIPFlowCacheMaxAge {
				delete(tcpSIPFlowCache, k)
			}
		}
	}

	tcpSIPFlowCache[flowKey] = tcpSIPFlowEntry{lastSeen: time.Now()}
}

// updateTCPSIPFlowTimestamp updates the last seen time for a flow
func updateTCPSIPFlowTimestamp(flowKey string) {
	tcpSIPFlowCacheMu.Lock()
	if entry, ok := tcpSIPFlowCache[flowKey]; ok {
		entry.lastSeen = time.Now()
		tcpSIPFlowCache[flowKey] = entry
	}
	tcpSIPFlowCacheMu.Unlock()
}

// udpSIPFlowCache tracks UDP flows that have been identified as SIP.
// This is used to classify non-first IPv6 fragments that are reassembled as
// synthetic UDP packets: the continuation bytes don't start with a SIP method,
// but the flow was already seen as SIP when the first fragment was processed.
var (
	udpSIPFlowCache   = make(map[string]tcpSIPFlowEntry) // reuses the same entry type
	udpSIPFlowCacheMu sync.RWMutex
)

// markUDPSIPFlow marks a UDP flow as SIP in the cache.
func markUDPSIPFlow(flowKey string) {
	udpSIPFlowCacheMu.Lock()
	defer udpSIPFlowCacheMu.Unlock()

	if len(udpSIPFlowCache) >= tcpSIPFlowCacheMaxSize {
		now := time.Now()
		for k, v := range udpSIPFlowCache {
			if now.Sub(v.lastSeen) > tcpSIPFlowCacheMaxAge {
				delete(udpSIPFlowCache, k)
			}
		}
	}
	udpSIPFlowCache[flowKey] = tcpSIPFlowEntry{lastSeen: time.Now()}
}

// isUDPSIPFlow checks if a UDP flow is cached as SIP.
func isUDPSIPFlow(flowKey string) bool {
	udpSIPFlowCacheMu.RLock()
	entry, ok := udpSIPFlowCache[flowKey]
	udpSIPFlowCacheMu.RUnlock()

	if !ok {
		return false
	}
	if time.Since(entry.lastSeen) > tcpSIPFlowCacheMaxAge {
		udpSIPFlowCacheMu.Lock()
		delete(udpSIPFlowCache, flowKey)
		udpSIPFlowCacheMu.Unlock()
		return false
	}
	return true
}

// ClearTCPSIPFlowCache clears the TCP SIP flow cache (used on session reset)
func ClearTCPSIPFlowCache() {
	tcpSIPFlowCacheMu.Lock()
	tcpSIPFlowCache = make(map[string]tcpSIPFlowEntry)
	tcpSIPFlowCacheMu.Unlock()
}

// ClearUDPSIPFlowCache clears the UDP SIP flow cache (used on session reset)
func ClearUDPSIPFlowCache() {
	udpSIPFlowCacheMu.Lock()
	udpSIPFlowCache = make(map[string]tcpSIPFlowEntry)
	udpSIPFlowCacheMu.Unlock()
}

// classifyICMPv6InnerPacket inspects the embedded invoking packet inside an ICMPv6
// error message (Types 1-4: Destination Unreachable, Packet Too Big, Time Exceeded,
// Parameter Problem) and returns a VoIP protocol name and info string when the inner
// payload is recognisable as SIP or RTP.
//
// gopacket does not recursively expose the inner layers of ICMPv6 error messages as
// regular packet layers, so pkt.TransportLayer() returns nil for these packets.
// We have to parse the embedded IPv6/UDP/payload bytes by hand.
func classifyICMPv6InnerPacket(pkt gopacket.Packet) (protocol, info string) {
	icmp6Layer := pkt.Layer(layers.LayerTypeICMPv6)
	if icmp6Layer == nil {
		return "", ""
	}
	icmp6, ok := icmp6Layer.(*layers.ICMPv6)
	if !ok {
		return "", ""
	}
	// Only ICMPv6 error messages (Types 1-4) embed the invoking packet.
	icmpType := icmp6.TypeCode.Type()
	if icmpType < 1 || icmpType > 4 {
		return "", ""
	}
	// LayerPayload() contains: unused(4 bytes for most types) + inner IPv6 packet.
	// The IPv6 version nibble (0x60) is at offset 0 or offset 4; scan both.
	payload := icmp6.LayerPayload()
	var innerIPv6 []byte
	for _, off := range []int{0, 4} {
		if off+40 <= len(payload) && (payload[off]>>4) == 6 {
			innerIPv6 = payload[off:]
			break
		}
	}
	if innerIPv6 == nil {
		return "", ""
	}
	// Next Header field is at byte 6 of the IPv6 header.
	// 17 = UDP.  Only check UDP inner packets for now (RTP/SIP are UDP).
	if innerIPv6[6] != 17 {
		return "", ""
	}
	// IPv6 header (40 bytes) + UDP header (8 bytes) = 48 bytes minimum.
	if len(innerIPv6) < 48 {
		return "", ""
	}
	udpPayload := innerIPv6[48:]
	if isSIPBytes(udpPayload) {
		return "SIP", "SIP (ICMPv6 error)"
	}
	// Minimal RTP header check: version=2, valid payload type (not RTCP 200-213).
	if len(udpPayload) >= 12 {
		if (udpPayload[0]>>6)&0x03 == 2 {
			pt := udpPayload[1] & 0x7f
			if pt <= 34 || (pt >= 96 && pt <= 127) {
				return "RTP", "RTP (ICMPv6 error)"
			}
		}
	}
	return "", ""
}

// Per-packet SIP extraction counters (for diagnostics)
var (
	perPacketExtractCalls int64
	perPacketCallIDFound  int64
	perPacketMediaFound   int64
	perPacketConnIPFound  int64
	perPacketRegistered   int64
	// SIP request vs response tracking
	sipRequestsProcessed  int64 // INVITE, REGISTER, etc.
	sipRequestsWithSDP    int64 // Requests that had media ports (INVITEs)
	sipResponsesProcessed int64 // SIP/2.0 responses
	sipResponsesWithSDP   int64 // Responses that had media ports
)

// Merge diagnostic counters
var (
	detectorMediaPortsFound int64 // Detector provided media_ports
	mergeFromCallIDSet      int64 // MergeFromCallID was set on packet
	rtpOnlyRegistered       int64 // RTP-only endpoints registered
	rtpRaceRecovered        int64 // RTP packets assigned to existing SIP call via race recovery
)

// GetPerPacketStats returns per-packet extraction statistics
func GetPerPacketStats() (calls, callIDs, media, connIP, registered int64) {
	return atomic.LoadInt64(&perPacketExtractCalls),
		atomic.LoadInt64(&perPacketCallIDFound),
		atomic.LoadInt64(&perPacketMediaFound),
		atomic.LoadInt64(&perPacketConnIPFound),
		atomic.LoadInt64(&perPacketRegistered)
}

// GetSIPTypeStats returns SIP request vs response statistics
func GetSIPTypeStats() (requests, requestsWithSDP, responses, responsesWithSDP int64) {
	return atomic.LoadInt64(&sipRequestsProcessed),
		atomic.LoadInt64(&sipRequestsWithSDP),
		atomic.LoadInt64(&sipResponsesProcessed),
		atomic.LoadInt64(&sipResponsesWithSDP)
}

// getRTPLookupStats returns RTP lookup statistics from CallTracker
// Returns: attempts, dstMatch, srcMatch, failed
func getRTPLookupStats() (attempts, dstMatch, srcMatch, failed int64) {
	return GetRTPLookupStats()
}

// GetMergeStats returns merge diagnostic statistics
func GetMergeStats() (detMediaPorts, mergeSet, rtpReg, raceRecovered int64) {
	return atomic.LoadInt64(&detectorMediaPortsFound),
		atomic.LoadInt64(&mergeFromCallIDSet),
		atomic.LoadInt64(&rtpOnlyRegistered),
		atomic.LoadInt64(&rtpRaceRecovered)
}

// GetMergeAggregatorStats returns merge statistics from CallAggregator (wrapper)
func GetMergeAggregatorStats() (attempts, syntheticFound, realFound, success int64) {
	return voip.GetMergeAggregatorStats()
}

// extractAndRegisterSIPFromPacket extracts Call-ID, media ports, and From/To from a SIP packet
// and registers them with the CallTracker for RTP correlation.
// This provides a backup path when TCP reassembly fails (mid-stream captures, fragmentation, etc.)
func extractAndRegisterSIPFromPacket(tracker *CallTracker, payload []byte, srcIP, dstIP string) {
	atomic.AddInt64(&perPacketExtractCalls, 1)

	if len(payload) == 0 {
		return
	}

	// Track whether this is a request or response
	isResponse := len(payload) >= 7 && payload[0] == 'S' && payload[1] == 'I' && payload[2] == 'P' && payload[3] == '/'
	if isResponse {
		atomic.AddInt64(&sipResponsesProcessed, 1)
	} else {
		atomic.AddInt64(&sipRequestsProcessed, 1)
	}

	if tracker == nil {
		return
	}

	// Extract Call-ID from packet payload
	callID := extractCallIDFromPayload(payload)
	if callID == "" {
		return
	}
	atomic.AddInt64(&perPacketCallIDFound, 1)

	// Extract media ports from SDP (if present)
	mediaPorts := extractMediaPortsFromSIP(payload)
	if len(mediaPorts) > 0 {
		atomic.AddInt64(&perPacketMediaFound, 1)

		// Track responses with SDP (these are critical for bidirectional RTP correlation)
		if isResponse {
			atomic.AddInt64(&sipResponsesWithSDP, 1)
		} else {
			atomic.AddInt64(&sipRequestsWithSDP, 1)
		}

		// Extract the SDP c= line IP (connection address) - this is where RTP should go
		// In SBC/B2BUA environments, the signaling IP (srcIP) differs from media IP
		mediaIP := extractConnectionIPFromPayload(payload)

		// Register with BOTH IPs to handle different environments:
		// - SBC/B2BUA: media_ip is correct, srcIP is wrong
		// - Direct/simple: srcIP is correct, media_ip might be 0.0.0.0
		registered := false
		if mediaIP != "" && mediaIP != "0.0.0.0" {
			tracker.RegisterMediaPorts(callID, mediaIP, mediaPorts, isResponse)
			registered = true
		}
		if srcIP != "" && srcIP != mediaIP {
			tracker.RegisterMediaPorts(callID, srcIP, mediaPorts, isResponse)
			registered = true
		}
		if registered {
			atomic.AddInt64(&perPacketRegistered, 1)
		}
	}

	// Extract From/To for call display
	from, to := extractFromToFromSIP(payload)
	if from != "" || to != "" {
		tracker.RegisterCallPartyInfo(callID, from, to)
	}
}

// extractConnectionIPFromPayload extracts the connection IP from SDP c= line in a byte payload
// Format: c=IN IP4 <ip_address>
func extractConnectionIPFromPayload(payload []byte) string {
	// Find SDP body (after blank line in SIP message)
	// SDP starts after \r\n\r\n
	sdpStart := -1
	for i := 0; i < len(payload)-3; i++ {
		if payload[i] == '\r' && payload[i+1] == '\n' && payload[i+2] == '\r' && payload[i+3] == '\n' {
			sdpStart = i + 4
			break
		}
	}
	if sdpStart < 0 || sdpStart >= len(payload) {
		return ""
	}

	// Scan for c= line in SDP body
	lineStart := sdpStart
	for i := sdpStart; i <= len(payload); i++ {
		if i == len(payload) || payload[i] == '\n' {
			line := payload[lineStart:i]
			// Trim \r if present
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}

			// Check for c= line: "c=IN IP4 x.x.x.x"
			if len(line) > 7 && line[0] == 'c' && line[1] == '=' {
				// Parse: c=IN IP4 10.0.0.1
				// Skip "c=" and find the IP (third field)
				fieldStart := 2
				fieldNum := 0
				for j := 2; j <= len(line); j++ {
					if j == len(line) || line[j] == ' ' {
						if fieldNum == 2 && j > fieldStart {
							// Third field is the IP address
							return string(line[fieldStart:j])
						}
						fieldNum++
						fieldStart = j + 1
					}
				}
			}
			lineStart = i + 1
		}
	}
	return ""
}

// extractCallIDFromPayload extracts Call-ID header from SIP message payload
// Handles both full form "Call-ID:" and compact form "i:"
func extractCallIDFromPayload(payload []byte) string {
	lineStart := 0
	for i := 0; i <= len(payload); i++ {
		if i == len(payload) || payload[i] == '\n' {
			line := payload[lineStart:i]
			// Trim \r if present
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}

			// Empty line = end of headers
			if len(line) == 0 {
				break
			}

			// Check for Call-ID header (case-insensitive)
			if len(line) > 8 {
				// "Call-ID:" (8 chars)
				if (line[0] == 'C' || line[0] == 'c') &&
					(line[1] == 'a' || line[1] == 'A') &&
					(line[2] == 'l' || line[2] == 'L') &&
					(line[3] == 'l' || line[3] == 'L') &&
					line[4] == '-' &&
					(line[5] == 'I' || line[5] == 'i') &&
					(line[6] == 'D' || line[6] == 'd') &&
					line[7] == ':' {
					return extractHeaderValue(line[8:])
				}
			}

			// Compact form "i:"
			if len(line) > 2 && (line[0] == 'i' || line[0] == 'I') && line[1] == ':' {
				return extractHeaderValue(line[2:])
			}

			lineStart = i + 1
		}
	}
	return ""
}

// extractHeaderValue extracts and trims the value from a header line
func extractHeaderValue(value []byte) string {
	// Skip leading whitespace
	start := 0
	for start < len(value) && (value[start] == ' ' || value[start] == '\t') {
		start++
	}
	// Trim trailing whitespace
	end := len(value)
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t' || value[end-1] == '\r' || value[end-1] == '\n') {
		end--
	}
	if start >= end {
		return ""
	}
	return string(value[start:end])
}

// SetVoIPModeEnabled enables or disables VoIP mode for TCP reassembly.
// When enabled, TCP traffic is passed through the SIP reassembler.
// When disabled, TCP traffic is not reassembled (matching `lc hunt` behavior).
func SetVoIPModeEnabled(enabled bool) {
	if enabled {
		atomic.StoreInt32(&voipModeEnabled, 1)
		logger.Debug("VoIP mode ENABLED - TCP packets will be fed to SIP assembler")
	} else {
		atomic.StoreInt32(&voipModeEnabled, 0)
		logger.Debug("VoIP mode DISABLED - TCP packets will NOT be fed to SIP assembler")
	}
}

// IsVoIPModeEnabled returns whether VoIP mode is active for TCP reassembly.
func IsVoIPModeEnabled() bool {
	return atomic.LoadInt32(&voipModeEnabled) == 1
}

// BridgeStats contains statistics about the packet bridge for diagnostics.
// These stats help identify backpressure issues where the TUI can't keep up
// with packet ingestion rate.
type BridgeStats struct {
	TCPDiagnostics         types.TCPDiagnostics
	PacketsReceived        int64 // Total packets received from capture
	PacketsDisplayed       int64 // Deprecated compatibility alias for PacketsDelivered
	BatchesSent            int64 // Batches successfully queued for TUI
	BatchesDropped         int64 // Batches dropped due to TUI backpressure
	QueueDepth             int64 // Current batch queue depth (0-tuiQueueSize)
	MaxQueueDepth          int64 // Peak queue depth seen
	SamplingRatio          int64 // Current sampling ratio * 1000 (e.g., 1000 = 100%, 500 = 50%)
	RecentDropRate         int64 // Recent drop rate * 1000 (last 5s window, for throttling)
	Running                int32 // 1 if bridge is running, 0 if stopped
	CaptureComplete        int32 // 1 if capture completed successfully (offline mode), 0 otherwise
	PendingPacketEvictions int64 // Live packets evicted from the bounded pending ring
	PacketsDelivered       int64 // Packets accepted by the model/list processing path
	InvalidEnvelopes       int64 // Nil or undecodable envelopes rejected at ingress
	PacketsSampledOut      int64 // Valid packets omitted from the detail feed
	BatchQueuePacketDrops  int64 // Detail packets dropped with a full batch queue
	DisplayRetentionRatio  int64 // Delivered valid ingress ratio * 1000

	// TCP SIP diagnostic counters
	TCPPacketsToAssembler int64 // TCP packets fed to the assembler
	SIPMessagesDetected   int64 // SIP messages detected via TCP reassembly
	TCPSIPFlowsMarked     int64 // TCP flows marked as SIP
	TCPSIPFlowLookups     int64 // Times isTCPSIPFlow was called
	TCPSIPFlowHits        int64 // Times isTCPSIPFlow returned true

	ReassemblyNormalDiscontinuities        int64
	ReassemblyNormalMissingBytes           int64
	ReassemblyExplicitFlushDiscontinuities int64
	ReassemblyExplicitFlushMissingBytes    int64
}

// recentDropTracker tracks batch drops over a sliding window for throttling
type recentDropTracker struct {
	mu           sync.Mutex
	windowSize   time.Duration
	events       []dropEvent
	totalSent    int
	totalDropped int
}

type dropEvent struct {
	timestamp time.Time
	dropped   bool
}

func (dt *recentDropTracker) reset() {
	dt.mu.Lock()
	dt.events = dt.events[:0]
	dt.totalSent = 0
	dt.totalDropped = 0
	dt.mu.Unlock()
}

var dropTracker = &recentDropTracker{
	windowSize: 5 * time.Second,
	events:     make([]dropEvent, 0, 1000),
}

// pendingPacketBuffer holds packets ready for the TUI to pull.
// This decouples packet production from TUI rendering - the TUI
// pulls packets when it's ready rather than being pushed to.
type pendingPacketBuffer struct {
	mu sync.Mutex

	// packets is the lossless offline/replay path. It is intentionally separate
	// from the bounded live ring so replay never inherits live shedding.
	packets []components.PacketDisplay

	// live is a fixed-capacity ring. head identifies the oldest packet and count
	// is the number of occupied slots. Live append, eviction, and drain therefore
	// scale with the incoming/drained batch rather than the queued backlog.
	live  []components.PacketDisplay
	head  int
	count int
}

const maxPendingLivePackets = 5000

var pendingPackets = &pendingPacketBuffer{
	packets: make([]components.PacketDisplay, 0, 2000),
	live:    make([]components.PacketDisplay, maxPendingLivePackets),
}

// addPackets adds packets to the pending buffer (called by bridge consumer)
func (pb *pendingPacketBuffer) addPackets(packets []components.PacketDisplay, preserveAll bool) {
	if len(packets) == 0 {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if preserveAll {
		pb.packets = append(pb.packets, packets...)
		return
	}

	evicted := 0
	for i := range packets {
		if pb.count == len(pb.live) {
			pb.live[pb.head] = packets[i]
			pb.head = (pb.head + 1) % len(pb.live)
			evicted++
			continue
		}
		write := (pb.head + pb.count) % len(pb.live)
		pb.live[write] = packets[i]
		pb.count++
	}
	if evicted > 0 {
		atomic.AddInt64(&bridgeStats.PendingPacketEvictions, int64(evicted))
		logger.Warn("pendingPackets: live ring capped, oldest packets evicted",
			"evicted", evicted,
			"capacity", len(pb.live))
	}
}

// drainPackets returns up to maxPackets pending packets.
// Called by TUI on a timer to pull new packets.
// Limiting per-tick processing prevents UI stutter during high traffic.
func (pb *pendingPacketBuffer) drainPackets(maxPackets int) []components.PacketDisplay {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if maxPackets <= 0 {
		return nil
	}
	if len(pb.packets) > 0 {
		return pb.drainOfflineLocked(maxPackets)
	}
	return pb.drainLiveLocked(maxPackets)
}

func (pb *pendingPacketBuffer) drainOfflineLocked(maxPackets int) []components.PacketDisplay {
	count := len(pb.packets)
	if count > maxPackets {
		count = maxPackets
	}

	result := make([]components.PacketDisplay, count)
	copy(result, pb.packets[:count])

	copy(pb.packets, pb.packets[count:])
	clear(pb.packets[len(pb.packets)-count:])
	pb.packets = pb.packets[:len(pb.packets)-count]
	return result
}

func (pb *pendingPacketBuffer) drainLiveLocked(maxPackets int) []components.PacketDisplay {
	if pb.count == 0 {
		return nil
	}
	count := min(pb.count, maxPackets)
	result := make([]components.PacketDisplay, count)
	first := min(count, len(pb.live)-pb.head)
	copy(result, pb.live[pb.head:pb.head+first])
	copy(result[first:], pb.live[:count-first])
	clear(pb.live[pb.head : pb.head+first])
	if first < count {
		clear(pb.live[:count-first])
	}
	pb.head = (pb.head + count) % len(pb.live)
	pb.count -= count
	if pb.count == 0 {
		pb.head = 0
	}
	return result
}

func (pb *pendingPacketBuffer) liveLen() int {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	return pb.count
}

// DrainPendingPackets returns pending packets for the TUI to process.
// This is the public API called by the TUI's tick handler.
// For live capture: Uses a bounded adaptive drain to prevent UI stutter.
// For offline capture: Returns ALL pending packets to ensure complete processing.
func DrainPendingPackets(preserveAll bool) []components.PacketDisplay {
	// In offline mode, drain all packets to ensure none are lost
	if preserveAll {
		return pendingPackets.drainPackets(int(^uint(0) >> 1))
	}
	// Drain more aggressively as backlog grows, while retaining a hard ceiling
	// so one Bubble Tea tick cannot monopolize terminal rendering.
	const (
		minPacketsPerTick = 50
		maxPacketsPerTick = 500
	)
	backlog := pendingPackets.liveLen()
	drain := max(minPacketsPerTick, backlog/4)
	drain = min(drain, maxPacketsPerTick)
	return pendingPackets.drainPackets(drain)
}

// recordBatchResult records a batch send result (success or drop)
func (dt *recentDropTracker) recordBatchResult(dropped bool) {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	now := time.Now()
	dt.events = append(dt.events, dropEvent{timestamp: now, dropped: dropped})
	if dropped {
		dt.totalDropped++
	} else {
		dt.totalSent++
	}

	// Trim old events
	cutoff := now.Add(-dt.windowSize)
	trimIdx := 0
	for trimIdx < len(dt.events) && dt.events[trimIdx].timestamp.Before(cutoff) {
		if dt.events[trimIdx].dropped {
			dt.totalDropped--
		} else {
			dt.totalSent--
		}
		trimIdx++
	}
	if trimIdx > 0 {
		dt.events = dt.events[trimIdx:]
	}

	// Compact if too much slack
	if cap(dt.events) > 2000 && len(dt.events) < cap(dt.events)/4 {
		newEvents := make([]dropEvent, len(dt.events), 1000)
		copy(newEvents, dt.events)
		dt.events = newEvents
	}
}

// getRecentDropRate returns the drop rate over the recent window (0-1000 scale)
func (dt *recentDropTracker) getRecentDropRate() int64 {
	dt.mu.Lock()
	defer dt.mu.Unlock()

	// Trim stale events first
	now := time.Now()
	cutoff := now.Add(-dt.windowSize)
	trimIdx := 0
	for trimIdx < len(dt.events) && dt.events[trimIdx].timestamp.Before(cutoff) {
		if dt.events[trimIdx].dropped {
			dt.totalDropped--
		} else {
			dt.totalSent--
		}
		trimIdx++
	}
	if trimIdx > 0 {
		dt.events = dt.events[trimIdx:]
	}

	total := dt.totalSent + dt.totalDropped
	if total < 10 {
		return 0 // Not enough data
	}
	return int64(dt.totalDropped) * 1000 / int64(total)
}

// bridgeStats holds global bridge statistics for diagnostics
var bridgeStats BridgeStats

// GetBridgeStats returns a copy of the current bridge statistics.
func GetBridgeStats() BridgeStats {
	received := atomic.LoadInt64(&bridgeStats.PacketsReceived)
	invalid := atomic.LoadInt64(&bridgeStats.InvalidEnvelopes)
	delivered := atomic.LoadInt64(&bridgeStats.PacketsDelivered)
	validIngress := received - invalid
	retention := int64(1000)
	if validIngress > 0 {
		retention = min(int64(1000), delivered*1000/validIngress)
	}
	return BridgeStats{
		TCPDiagnostics:                         currentTUISIPDiagnostics(),
		PacketsReceived:                        received,
		PacketsDisplayed:                       atomic.LoadInt64(&bridgeStats.PacketsDisplayed),
		BatchesSent:                            atomic.LoadInt64(&bridgeStats.BatchesSent),
		BatchesDropped:                         atomic.LoadInt64(&bridgeStats.BatchesDropped),
		QueueDepth:                             atomic.LoadInt64(&bridgeStats.QueueDepth),
		MaxQueueDepth:                          atomic.LoadInt64(&bridgeStats.MaxQueueDepth),
		SamplingRatio:                          atomic.LoadInt64(&bridgeStats.SamplingRatio),
		RecentDropRate:                         dropTracker.getRecentDropRate(),
		Running:                                atomic.LoadInt32(&bridgeStats.Running),
		CaptureComplete:                        atomic.LoadInt32(&bridgeStats.CaptureComplete),
		PendingPacketEvictions:                 atomic.LoadInt64(&bridgeStats.PendingPacketEvictions),
		PacketsDelivered:                       delivered,
		InvalidEnvelopes:                       invalid,
		PacketsSampledOut:                      atomic.LoadInt64(&bridgeStats.PacketsSampledOut),
		BatchQueuePacketDrops:                  atomic.LoadInt64(&bridgeStats.BatchQueuePacketDrops),
		DisplayRetentionRatio:                  retention,
		TCPPacketsToAssembler:                  atomic.LoadInt64(&bridgeStats.TCPPacketsToAssembler),
		SIPMessagesDetected:                    atomic.LoadInt64(&bridgeStats.SIPMessagesDetected),
		TCPSIPFlowsMarked:                      atomic.LoadInt64(&bridgeStats.TCPSIPFlowsMarked),
		TCPSIPFlowLookups:                      atomic.LoadInt64(&bridgeStats.TCPSIPFlowLookups),
		TCPSIPFlowHits:                         atomic.LoadInt64(&bridgeStats.TCPSIPFlowHits),
		ReassemblyNormalDiscontinuities:        atomic.LoadInt64(&bridgeStats.ReassemblyNormalDiscontinuities),
		ReassemblyNormalMissingBytes:           atomic.LoadInt64(&bridgeStats.ReassemblyNormalMissingBytes),
		ReassemblyExplicitFlushDiscontinuities: atomic.LoadInt64(&bridgeStats.ReassemblyExplicitFlushDiscontinuities),
		ReassemblyExplicitFlushMissingBytes:    atomic.LoadInt64(&bridgeStats.ReassemblyExplicitFlushMissingBytes),
	}
}

// ClearPendingPackets clears any leftover packets from previous capture sessions.
// This should be called when starting a new capture to avoid mixing old and new packets.
func ClearPendingPackets() {
	pendingPackets.mu.Lock()
	defer pendingPackets.mu.Unlock()
	clear(pendingPackets.packets)
	pendingPackets.packets = pendingPackets.packets[:0]
	clear(pendingPackets.live)
	pendingPackets.head = 0
	pendingPackets.count = 0
}

// ResetBridgeStats resets bridge statistics to zero.
func ResetBridgeStats() {
	resetTUISIPDiagnostics()
	resetIngressTelemetry()
	dropTracker.reset()
	atomic.StoreInt64(&bridgeStats.PacketsReceived, 0)
	atomic.StoreInt64(&bridgeStats.PacketsDisplayed, 0)
	atomic.StoreInt64(&bridgeStats.BatchesSent, 0)
	atomic.StoreInt64(&bridgeStats.BatchesDropped, 0)
	atomic.StoreInt64(&bridgeStats.QueueDepth, 0)
	atomic.StoreInt64(&bridgeStats.MaxQueueDepth, 0)
	atomic.StoreInt64(&bridgeStats.SamplingRatio, 1000) // Default to 100%
	atomic.StoreInt64(&bridgeStats.PendingPacketEvictions, 0)
	atomic.StoreInt64(&bridgeStats.PacketsDelivered, 0)
	atomic.StoreInt64(&bridgeStats.InvalidEnvelopes, 0)
	atomic.StoreInt64(&bridgeStats.PacketsSampledOut, 0)
	atomic.StoreInt64(&bridgeStats.BatchQueuePacketDrops, 0)
	atomic.StoreInt64(&bridgeStats.DisplayRetentionRatio, 1000)
	atomic.StoreInt64(&bridgeStats.ReassemblyNormalDiscontinuities, 0)
	atomic.StoreInt64(&bridgeStats.ReassemblyNormalMissingBytes, 0)
	atomic.StoreInt64(&bridgeStats.ReassemblyExplicitFlushDiscontinuities, 0)
	atomic.StoreInt64(&bridgeStats.ReassemblyExplicitFlushMissingBytes, 0)
	atomic.StoreInt32(&bridgeStats.CaptureComplete, 0)
	// Note: Running is not reset here - it reflects actual bridge state
}

// NormalizeCaptureStream adapts local capture records at the ingress boundary.
// The returned channel is closed after input is drained.
func NormalizeCaptureStream(ctx context.Context, packetChan <-chan capture.PacketInfo, kind pipeline.SourceKind) <-chan *pipeline.PacketEnvelope {
	// Absorb short bridge stalls without allowing normalization to consume an
	// unbounded amount of memory. Capture has its own bounded buffer upstream.
	const normalizationQueueSize = 256
	envelopes := make(chan *pipeline.PacketEnvelope, normalizationQueueSize)
	go func() {
		defer close(envelopes)
		if err := captureadapter.Stream(ctx, packetChan, envelopes, kind); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("Failed to normalize TUI capture stream", "error", err, "source_kind", kind)
		}
	}()
	return envelopes
}

// StartEnvelopeBridge creates a bridge between normalized local capture and TUI.
// It translates normalized envelopes into TUI events.
// Uses intelligent sampling and throttling to handle high packet rates.
//
// The bridge uses a buffered channel and separate consumer goroutine to
// prevent blocking when the TUI's Update() loop falls behind. This avoids
// the producer-consumer deadlock that can occur with direct program.Send().
//
// The pause signal allows the bridge to block when capture is paused,
// reducing CPU usage to near-idle.
func StartEnvelopeBridge(packetChan <-chan *pipeline.PacketEnvelope, program *tea.Program, pause *PauseSignal, tracker *CallTracker, preserveAll bool, aggregator *LocalCallAggregator, analysisOptions ...LocalEventAnalysisOptions) {
	// Wait for TUI to be fully initialized before processing packets.
	// This prevents race conditions where messages are sent before
	// Bubbletea has completed terminal setup, which can cause
	// "kevent: bad file descriptor" errors.
	WaitForTUIReady()

	// Mark bridge as running
	atomic.StoreInt32(&bridgeStats.Running, 1)
	defer atomic.StoreInt32(&bridgeStats.Running, 0)

	bridge := newEnvelopeBridgePipeline(program, pause, tracker, preserveAll, aggregator)
	if len(analysisOptions) != 0 {
		bridge.analysis = analysisOptions[0]
	}
	bridge.run(packetChan)
}

// LocalEventAnalysisOptions defines the stable identity inputs for one local
// capture session. Offline source order is the user-specified file order.
type LocalEventAnalysisOptions struct {
	Policy          *eventconfig.Config
	NodeID          string
	InputIdentity   string
	AnalysisProfile string
	SourceOrdering  []string
	CaptureScope    events.CaptureScope
	Partial         bool
	deliver         func(types.EventBatch)
}

// envelopeBridgePipeline owns the local capture stages. StartEnvelopeBridge is
// intentionally only the lifecycle/composition boundary used by cmd/watch.
type envelopeBridgePipeline struct {
	program     *tea.Program
	pause       *PauseSignal
	tracker     *CallTracker
	preserveAll bool
	aggregator  *LocalCallAggregator
	analysis    LocalEventAnalysisOptions
	now         func() time.Time

	// onBatchQueued is a test seam for observing the exact point at which a
	// batch becomes owned by the consumer. Production pipelines leave it nil.
	onBatchQueued func()
}

func newEnvelopeBridgePipeline(program *tea.Program, pause *PauseSignal, tracker *CallTracker, preserveAll bool, aggregator *LocalCallAggregator) *envelopeBridgePipeline {
	return &envelopeBridgePipeline{
		program: program, pause: pause, tracker: tracker,
		preserveAll: preserveAll, aggregator: aggregator, now: time.Now,
	}
}

func (b *envelopeBridgePipeline) run(packetChan <-chan *pipeline.PacketEnvelope) {
	program, pause, tracker := b.program, b.pause, b.tracker
	preserveAll, aggregator := b.preserveAll, b.aggregator
	now := b.now
	if now == nil {
		now = time.Now
	}

	const (
		batchInterval = constants.TUITickInterval // Batch interval
		tuiQueueSize  = 10                        // Buffered channel capacity for TUI batches
	)

	reassembly := newTUISIPReassemblyStage(tracker, aggregator)
	defer reassembly.close()

	batch := make([]components.PacketDisplay, 0, 100)
	sampling := newDisplaySamplingPolicy(preserveAll, now())
	ingressTelemetry := newIngressTelemetryAccumulator(now())

	ticker := time.NewTicker(batchInterval)
	defer ticker.Stop()

	// Buffered channel to decouple packet conversion from TUI rendering.
	// This prevents program.Send() from blocking the bridge when TUI is slow.
	tuiBatchChan := make(chan PacketBatchMsg, tuiQueueSize)
	eventHandler := newLocalTUIEventHandler(program, preserveAll)
	eventHandler.localEventSink = b.analysis.deliver
	if eventHandler.localEventSink == nil {
		eventHandler.localEventSink = pendingLocalEvents.addBatch
	}
	eventRuntime, eventDispatcher := b.startEventAnalysis(eventHandler)
	if eventRuntime != nil {
		defer func() {
			eventRuntime.EOF()
			eventRuntime.Close()
			if err := eventDispatcher.Close(context.Background()); err != nil {
				logger.Error("Failed to drain local event analysis", "error", err)
			}
		}()
	}

	// Consumer goroutine: reads from tuiBatchChan and adds to pending buffer.
	// The TUI pulls from the pending buffer on its own timer, so this never blocks.
	// Batches accepted before a pause remain pending; dropping them here would be
	// an unaccounted loss stage and break the bridge counter reconciliation.
	consumerDone := make(chan struct{})
	var consumerPacketsReceived int64
	go func() {
		defer close(consumerDone)
		defer atomic.StoreInt64(&bridgeStats.QueueDepth, 0)
		defer func() {
			logger.Debug("Bridge consumer: shutting down",
				"total_packets_added_to_pending", consumerPacketsReceived)
		}()

		for {
			select {
			case msg, ok := <-tuiBatchChan:
				if !ok {
					// Channel closed
					return
				}
				atomic.StoreInt64(&bridgeStats.QueueDepth, int64(len(tuiBatchChan)))
				// Add to pending buffer (never blocks - TUI pulls when ready)
				consumerPacketsReceived += int64(len(msg.Packets))
				eventHandler.OnPacketBatch(msg.Packets)
			}
		}
	}()

	// sendBatch queues a batch for the TUI consumer.
	// For live capture: Uses non-blocking send to prevent deadlock when TUI is slow.
	// For offline capture: Uses blocking send to ensure all packets are processed.
	sendBatch := func() {
		if len(batch) > 0 {
			msg := PacketBatchMsg{Packets: batch}

			if preserveAll {
				// Blocking send - wait until TUI is ready (offline mode)
				tuiBatchChan <- msg
				atomic.AddInt64(&bridgeStats.BatchesSent, 1)
				dropTracker.recordBatchResult(false)
			} else {
				// Non-blocking send - drop if TUI is slow (live capture)
				select {
				case tuiBatchChan <- msg:
					// Successfully queued
					atomic.AddInt64(&bridgeStats.BatchesSent, 1)
					dropTracker.recordBatchResult(false)
					if b.onBatchQueued != nil {
						b.onBatchQueued()
					}
				default:
					// TUI is behind - drop batch to prevent blocking
					atomic.AddInt64(&bridgeStats.BatchesDropped, 1)
					atomic.AddInt64(&bridgeStats.BatchQueuePacketDrops, int64(len(batch)))
					dropTracker.recordBatchResult(true)
					logger.Debug("TUI backpressure: dropped packet batch",
						"batch_size", len(batch),
						"total_dropped", atomic.LoadInt64(&bridgeStats.BatchesDropped))
				}
			}
			batch = make([]components.PacketDisplay, 0, 100)

			// Update queue depth stats
			depth := int64(len(tuiBatchChan))
			atomic.StoreInt64(&bridgeStats.QueueDepth, depth)
			// Update max if current depth is higher
			for {
				maxDepth := atomic.LoadInt64(&bridgeStats.MaxQueueDepth)
				if depth <= maxDepth {
					break
				}
				if atomic.CompareAndSwapInt64(&bridgeStats.MaxQueueDepth, maxDepth, depth) {
					break
				}
			}
		}
	}

	for {
		// Check pause state at loop start - block until resumed
		if pause != nil && pause.IsPaused() {
			sendBatch()  // Flush current batch before blocking
			pause.Wait() // Block until resumed
			continue
		}

		select {
		case <-pause.C():
			// Pause signaled mid-select, loop back to check and block
			continue

		case env, ok := <-packetChan:
			if !ok {
				if snapshot, publish := ingressTelemetry.snapshot(now(), true); publish {
					publishIngressTelemetry(snapshot)
				}
				// Channel closed, send remaining batch and shutdown consumer
				pendingBatchSize := len(batch)
				sendBatch() // Send final batch before capturing stats
				logger.Debug("Bridge: final batch sent, closing consumer channel")
				close(tuiBatchChan)
				<-consumerDone // Wait for consumer to finish

				// Capture final stats AFTER sending the last batch
				finalPacketsReceived := atomic.LoadInt64(&bridgeStats.PacketsReceived)
				finalPacketsDisplayed := atomic.LoadInt64(&bridgeStats.PacketsDisplayed)
				finalBatchesSent := atomic.LoadInt64(&bridgeStats.BatchesSent)
				finalBatchesDropped := atomic.LoadInt64(&bridgeStats.BatchesDropped)

				logger.Info("Bridge: packet channel closed, shutting down",
					"packets_received", finalPacketsReceived,
					"packets_displayed", finalPacketsDisplayed,
					"batches_sent", finalBatchesSent,
					"batches_dropped", finalBatchesDropped,
					"final_batch_size", pendingBatchSize)

				// Mark capture as successfully completed (for health indicator)
				atomic.StoreInt32(&bridgeStats.CaptureComplete, 1)

				logger.Debug("Bridge: consumer finished, exiting")
				return
			}

			atomic.AddInt64(&bridgeStats.PacketsReceived, 1)
			if env == nil {
				atomic.AddInt64(&bridgeStats.InvalidEnvelopes, 1)
				continue
			}
			pkt := env.Packet()
			if pkt == nil {
				atomic.AddInt64(&bridgeStats.InvalidEnvelopes, 1)
				continue
			}
			if !ingressTelemetry.observe(env) {
				atomic.AddInt64(&bridgeStats.InvalidEnvelopes, 1)
				continue
			}

			reassembly.process(env)
			if eventRuntime != nil {
				source := eventanalysis.Source{
					NodeID:         b.analysis.NodeID,
					InterfaceIndex: env.Source.InterfaceIndex,
					CaptureScope:   b.analysis.CaptureScope,
					Partial:        b.analysis.Partial,
				}
				if env.Source.Kind == pipeline.SourcePCAPReplay {
					source.CaptureSource = "pcap"
					source.InputFile = env.Source.InputFile
					if source.InputFile == "" {
						source.InputFile = env.Source.InterfaceName
					}
				} else {
					source.CaptureSource = "live"
					source.InterfaceName = env.Source.InterfaceName
				}
				if err := eventRuntime.ObservePacket(source, captureadapter.ToPacketInfo(env)); err != nil {
					logger.Debug("Skipping invalid packet in local event analysis", "error", err)
				} else if preserveAll {
					// Offline replay is lossless and deterministically ordered. Drain
					// each admission before reading the next packet so the dispatcher's
					// non-blocking queue can never omit a burst from a fast PCAP.
					if err := eventDispatcher.Flush(context.Background()); err != nil {
						logger.Error("Failed to flush offline local events", "error", err)
					}
				}
			}

			if sampling.shouldDisplay(env, ingressTelemetry.packets, now()) {
				// Full conversion to extract all metadata (SDP, etc.)
				packet := convertEnvelope(env, tracker)
				batch = append(batch, packet)
			} else {
				atomic.AddInt64(&bridgeStats.PacketsSampledOut, 1)
			}

			// Send if batch is large enough
			if len(batch) >= 50 {
				sendBatch()
			}

		case <-ticker.C:
			if snapshot, publish := ingressTelemetry.snapshot(now(), false); publish {
				publishIngressTelemetry(snapshot)
			}
			// Send batch on interval
			sendBatch()
		}
	}
}

func (b *envelopeBridgePipeline) startEventAnalysis(handler *TUIEventHandler) (*eventanalysis.Runtime, *events.Dispatcher) {
	owned, policyErr := resolveLocalEventOptions(b.analysis)
	if policyErr != nil {
		logger.Error("Invalid local event policy", "error", policyErr)
		return nil, nil
	}
	b.analysis = owned
	nodeID := b.analysis.NodeID
	if nodeID == "" {
		nodeID = "watch-local"
		b.analysis.NodeID = nodeID
	}
	var producer *events.Producer
	var err error
	if b.preserveAll {
		inputIdentity := b.analysis.InputIdentity
		if inputIdentity == "" {
			inputIdentity = strings.Join(b.analysis.SourceOrdering, "\x00")
		}
		if inputIdentity == "" {
			inputIdentity = "offline-capture"
		}
		analysisProfile := b.analysis.AnalysisProfile
		if analysisProfile == "" {
			analysisProfile = "watch-eventanalysis-v1"
		}
		producer, err = events.NewOfflineProducer(nodeID, events.OfflineSession{
			InputIdentity: inputIdentity, AnalysisProfile: analysisProfile, AnalysisRevision: eventconfig.ReplayActivityRevision,
			SourceOrdering: append([]string(nil), b.analysis.SourceOrdering...),
		})
	} else {
		producer, err = events.NewLiveProducer(nodeID)
	}
	if err != nil {
		logger.Error("Failed to create local event identity", "error", err)
		return nil, nil
	}
	dispatcher, err := events.NewDispatcher(events.Config{
		QueueSize: 1024, SinkQueueSize: 1024, DropPolicy: events.DropNew, Producer: producer,
	})
	if err != nil {
		logger.Error("Failed to create local event dispatcher", "error", err)
		return nil, nil
	}
	sink := newLocalEventSink(256, b.preserveAll, handler.OnEventBatch)
	if err := dispatcher.Register(sink); err != nil {
		logger.Error("Failed to register local event sink", "error", err)
		_ = sink.Close(context.Background())
		return nil, nil
	}
	runtime, err := eventanalysis.New(eventanalysis.Config{
		Policy:           b.analysis.Policy,
		AnalysisEpoch:    producer.SessionID(),
		Dispatcher:       dispatcher,
		LosslessDelivery: b.preserveAll,
		LiveExpiry:       !b.preserveAll,
	})
	if err != nil {
		logger.Error("Failed to create local event runtime", "error", err)
		_ = sink.Close(context.Background())
		return nil, nil
	}
	if err := dispatcher.Start(context.Background()); err != nil {
		logger.Error("Failed to start local event dispatcher", "error", err)
		runtime.Close()
		_ = sink.Close(context.Background())
		return nil, nil
	}
	return runtime, dispatcher
}

// convertEnvelopeFast is the envelope-native lightweight display adapter.
// It uses shared extraction logic with TUI-specific fast SIP detection.
func convertEnvelopeFast(env *pipeline.PacketEnvelope, tracker ...*CallTracker) components.PacketDisplay {
	var callTracker *CallTracker
	if len(tracker) > 0 {
		callTracker = tracker[0]
	}
	pkt := env.Packet()

	// Use shared extraction for basic fields
	fields := capture.ExtractPacketFields(pkt)

	display := components.PacketDisplay{
		Timestamp: pkt.Metadata().Timestamp,
		SrcIP:     fields.SrcIP,
		DstIP:     fields.DstIP,
		SrcPort:   fields.SrcPort,
		DstPort:   fields.DstPort,
		Protocol:  internProtocol(fields.Protocol),
		Transport: fields.Transport,
		Length:    pkt.Metadata().Length,
		Info:      "",  // Skip info in fast mode
		RawData:   nil, // Don't copy raw data for performance
		Interface: env.Source.InterfaceName,
		LinkType:  env.LinkType,
	}

	// Fast SIP detection for VoIP over TCP/UDP
	if fields.HasTransport {
		if transLayer := pkt.TransportLayer(); transLayer != nil {
			switch trans := transLayer.(type) {
			case *layers.TCP:
				payload := trans.LayerPayload()
				if isSIPBytes(payload) {
					display.Protocol = internProtocol("SIP")
					// Cache the flow for future packets
					flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
					markTCPSIPFlow(flowKey)
					// NOTE: Don't call extractAndRegisterSIPFromPacket for TCP here.
					// TCP packets may contain partial SIP messages, leading to incorrect
					// CallID extraction that overwrites correct registrations from TCP reassembly.
					// Let TCP reassembly handle registration with complete messages.
				} else {
					// Check flow cache - populated by TCP reassembly handler
					// This replaces heuristic detection (port-based, header-based)
					// which caused false positives with encrypted traffic
					flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
					if isTCPSIPFlow(flowKey) {
						updateTCPSIPFlowTimestamp(flowKey)
						display.Protocol = internProtocol("SIP")
					}
				}
			case *layers.UDP:
				payload := trans.LayerPayload()
				flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
				if isSIPBytes(payload) {
					display.Protocol = internProtocol("SIP")
					// Mark the flow so non-first-fragment continuations are also classified as SIP.
					markUDPSIPFlow(flowKey)
					// Extract Call-ID and register with CallTracker for RTP correlation
					extractAndRegisterSIPFromPacket(callTracker, payload, fields.SrcIP, fields.DstIP)
				} else if isUDPSIPFlow(flowKey) {
					display.Protocol = internProtocol("SIP")
					display.Info = "UDP SIP (continuation)"
				}
			}
		}
	}

	// ICMPv6 error messages embed the invoking packet; classify by inner payload.
	if display.Protocol == "ICMPv6" {
		if proto, info := classifyICMPv6InnerPacket(pkt); proto != "" {
			display.Protocol = internProtocol(proto)
			display.Info = info
		}
	}

	if m := capture.RADIUSDisplay(capture.PacketInfo{Packet: pkt, LinkType: env.LinkType, RADIUS: env.RADIUS}); m != nil {
		display.RADIUSData, display.Protocol, display.Info = m, "RADIUS", m.Summary()
	}
	return display
}

// convertEnvelope translates a normalized packet into the existing TUI display
// contract without reconstructing a capture-layer record. It uses shared
// extraction logic enhanced with protocol detection.
func convertEnvelope(env *pipeline.PacketEnvelope, tracker *CallTracker) components.PacketDisplay {
	return convertEnvelopeWithState(env, tracker, detector.GetDefault(), liveSIPFlows{})
}

func convertEnvelopeWithState(env *pipeline.PacketEnvelope, tracker *CallTracker, protocols *detector.Detector, flows sipFlowState) components.PacketDisplay {
	return convertEnvelopeWithRawOwnership(env, tracker, protocols, flows, true)
}

// convertEnvelopeWithRawOwnership can borrow packet bytes for synchronous offline
// indexing. Callers retaining the display after the packet's lifetime must copy.
func convertEnvelopeWithRawOwnership(env *pipeline.PacketEnvelope, tracker *CallTracker, protocols *detector.Detector, flows sipFlowState, copyRaw bool) components.PacketDisplay {
	pkt := env.Packet()

	// Use shared extraction for basic fields
	fields := capture.ExtractPacketFields(pkt)

	// Copy raw data for packet display
	rawData := pkt.Data()
	if copyRaw && rawData != nil {
		rawData = make([]byte, len(pkt.Data()))
		copy(rawData, pkt.Data())
	}

	display := components.PacketDisplay{
		Timestamp: pkt.Metadata().Timestamp,
		SrcIP:     fields.SrcIP,
		DstIP:     fields.DstIP,
		SrcPort:   fields.SrcPort,
		DstPort:   fields.DstPort,
		Protocol:  fields.Protocol,
		Transport: fields.Transport,
		Length:    pkt.Metadata().Length,
		Info:      fields.Info,
		RawData:   rawData,
		Interface: env.Source.InterfaceName,
		LinkType:  env.LinkType,
	}

	if provenance := env.Source.PacketProvenance; provenance != nil {
		display.FileFacts = capture.FilePacketFacts(provenance, env.Original != nil)
		display.FileFacts.CaptureEpoch = env.Source.ObservationScope.CaptureEpoch()
		display.FileFacts.SourceNodeID = env.Source.NodeID
		if display.FileFacts.SourceNodeID == "" {
			display.FileFacts.SourceNodeID = env.Source.ObservationScope.NodeID()
		}
		display.FileFacts.ProducerSessionID = env.Source.ProducerSessionID
		if display.FileFacts.ProducerSessionID == "" {
			display.FileFacts.ProducerSessionID = env.Source.ObservationScope.ProducerSessionID()
		}
		if env.Source.Kind == pipeline.SourceGRPC {
			display.FileFacts.TransportCaptureEpoch = env.Source.CaptureEpoch
		}
		if !env.Source.ObservationScope.Available() && env.Source.Kind == pipeline.SourcePCAPReplay {
			display.FileFacts.CaptureEpoch = env.Source.CaptureEpoch
		}
		display.FileFacts.ObservationTime = env.Source.ObservationTime
		display.FileFacts.ObservationTimeKnown = env.Source.ObservationTimeKnown
		if env.Source.OfflineRepresentation != 0 {
			display.FileFacts.Representation = types.FilePacketRepresentation(env.Source.OfflineRepresentation)
		}
	}

	if original := env.Original; original != nil {
		recipe := original.Recipe()
		display.ViewRecipe = &recipe
		if display.FileFacts != nil {
			factRecipe := recipe.Clone()
			display.FileFacts.ViewRecipe = &factRecipe
		}
		display.RawData = original.Data()
		if copyRaw {
			display.RawData = append([]byte(nil), display.RawData...)
		}
		display.Timestamp = original.CaptureInfo().Timestamp
		display.Length = original.CaptureInfo().Length
		display.LinkType = original.LinkType()
	}
	if packetview.StatusOf(pkt) != packetview.Terminal {
		return display
	}
	// Use centralized detector for application layer protocols
	detectionResult := protocols.Detect(pkt)

	// DEBUG: Log UDP packets in RTP port range that aren't detected as RTP
	if detectionResult != nil && detectionResult.Protocol != "unknown" {
		display.Protocol = detectionResult.Protocol

		// Generate display info from metadata
		display.Info = buildProtocolInfo(detectionResult, pkt, &display, tracker)

		// If detected as SIP, cache the flow for continuation-segment classification.
		if detectionResult.Protocol == "SIP" {
			flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
			if fields.Protocol == "TCP" {
				// TCP packets may contain partial SIP messages - let TCP reassembly handle
				// registration; only cache the flow here.
				flows.markTCP(flowKey)
			} else if fields.Protocol == "UDP" {
				// Mark UDP flow so non-first IPv6 fragment continuations are classified as SIP.
				flows.markUDP(flowKey)
			}
		}
		// NOTE: UDP SIP endpoint registration is now handled in buildProtocolInfo() via detector path.
		// This avoids potential CallID mismatches between detector and extractCallIDFromPayload().
		// The detector path uses display.VoIPData.CallID which is also used for call creation,
		// ensuring endpoints are registered under the correct CallID.
	}

	// TCP SIP detection via flow cache
	// The flow cache is populated by TCP reassembly handler when complete SIP messages are detected.
	// This replaces heuristic detection (port-based, header-based) which caused false positives.
	if fields.Protocol == "TCP" && (detectionResult == nil || detectionResult.Protocol == "unknown" || display.Protocol == "TCP") {
		flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
		if flows.isTCP(flowKey) {
			flows.markTCP(flowKey)
			display.Protocol = "SIP"
			display.Info = "TCP SIP (continuation)"
		}
	}

	// UDP SIP detection via flow cache (for non-first IPv6 fragment continuations).
	if fields.Protocol == "UDP" && (detectionResult == nil || detectionResult.Protocol == "unknown" || display.Protocol == "UDP") {
		flowKey := getTCPFlowKey(fields.SrcIP, fields.DstIP, fields.SrcPort, fields.DstPort)
		if flows.isUDP(flowKey) {
			display.Protocol = "SIP"
			display.Info = "UDP SIP (continuation)"
		}
	}

	// ICMPv6 error messages embed the invoking packet; classify by inner payload.
	if display.Protocol == "ICMPv6" {
		if proto, info := classifyICMPv6InnerPacket(pkt); proto != "" {
			display.Protocol = proto
			display.Info = info
		}
	}

	// Final fallback: if still unknown, list what layers we detected
	if display.Protocol == "unknown" && display.SrcIP == "unknown" {
		layers := pkt.Layers()
		if len(layers) > 0 {
			layerNames := make([]string, 0, len(layers))
			for _, layer := range layers {
				layerNames = append(layerNames, layer.LayerType().String())
			}
			display.Protocol = "Unknown"
			display.Info = "Layers: " + strings.Join(layerNames, ", ")
		} else {
			display.Protocol = "Malformed"
			display.Info = fmt.Sprintf("%d bytes", display.Length)
		}
	}

	if m := capture.RADIUSDisplay(capture.PacketInfo{Packet: pkt, LinkType: env.LinkType, RADIUS: env.RADIUS}); m != nil {
		display.RADIUSData, display.Protocol, display.Info = m, "RADIUS", m.Summary()
	}
	return display
}

// buildProtocolInfo generates display info from detector metadata
func buildProtocolInfo(result *signatures.DetectionResult, pkt gopacket.Packet, display *components.PacketDisplay, tracker *CallTracker) string {
	switch result.Protocol {
	case "SIP":
		// Convert metadata to VoIPData for compatibility
		display.VoIPData = metadataToVoIPData(result.Metadata)
		enrichDisplaySMSFromPacket(display, pkt)

		// Feed SIP packet to offline tracker for RTP-to-CallID mapping
		// Use media_ports and media_ip from detector metadata (parsed from SDP)
		if tracker != nil && display.VoIPData != nil && display.VoIPData.CallID != "" {
			if mediaPorts, ok := result.Metadata["media_ports"].([]uint16); ok && len(mediaPorts) > 0 {
				atomic.AddInt64(&detectorMediaPortsFound, 1)
				// Log SDP port registration
				mediaIP, _ := result.Metadata["media_ip"].(string)
				method, _ := result.Metadata["method"].(string)
				statusCode, hasStatus := result.Metadata["status_code"]
				msgType := method
				if hasStatus {
					msgType = fmt.Sprintf("%v", statusCode)
				}
				logger.Debug("SIP with SDP ports",
					"call_id", display.VoIPData.CallID,
					"msg_type", msgType,
					"media_ip", mediaIP,
					"ports", mediaPorts,
					"src_ip", display.SrcIP)
				// Determine if this is a response (has status_code) or request (has method)
				// Responses are typically 200 OK with callee's SDP
				_, isResponse := result.Metadata["status_code"]

				// Register with BOTH IPs to handle different environments:
				// - SBC/B2BUA: media_ip differs from signaling IP
				// - Direct/simple: srcIP is correct, media_ip might be 0.0.0.0
				// Check for existing RTP-only calls and trigger merge if found
				var syntheticCallID string
				if mediaIP != "" && mediaIP != "0.0.0.0" {
					if sid := tracker.RegisterMediaPorts(display.VoIPData.CallID, mediaIP, mediaPorts, isResponse); sid != "" && syntheticCallID == "" {
						syntheticCallID = sid
					}
				}
				if display.SrcIP != "" && display.SrcIP != mediaIP {
					if sid := tracker.RegisterMediaPorts(display.VoIPData.CallID, display.SrcIP, mediaPorts, isResponse); sid != "" && syntheticCallID == "" {
						syntheticCallID = sid
					}
				}
				if syntheticCallID != "" {
					display.VoIPData.MergeFromCallID = syntheticCallID
					atomic.AddInt64(&mergeFromCallIDSet, 1)
				}
			} else {
				// SIP message without SDP (late offer INVITE, or non-SDP response)
				method, _ := result.Metadata["method"].(string)
				statusCode, hasStatus := result.Metadata["status_code"]
				// Only log INVITEs without SDP and 200 responses without SDP
				// (these are the interesting late-offer cases)
				if method == "INVITE" || (hasStatus && statusCode == 200) {
					msgType := method
					if hasStatus {
						msgType = fmt.Sprintf("%v", statusCode)
					}
					logger.Debug("SIP without SDP ports",
						"call_id", display.VoIPData.CallID,
						"msg_type", msgType,
						"src_ip", display.SrcIP)
				}
			}
			// Store From/To info for RTP-created calls to inherit
			if display.VoIPData.From != "" || display.VoIPData.To != "" {
				tracker.RegisterCallPartyInfo(display.VoIPData.CallID, display.VoIPData.From, display.VoIPData.To)
			}
		}

		if firstLine, ok := result.Metadata["first_line"].(string); ok {
			if len(firstLine) > 60 {
				firstLine = firstLine[:60] + "..."
			}
			return firstLine
		}
		return "SIP message"

	case "RTP":
		display.VoIPData = metadataToVoIPData(result.Metadata)

		// Query offline tracker for CallID based on IP/port
		if tracker != nil && display.VoIPData != nil {
			callID := tracker.GetCallIDForRTPPacket(display.SrcIP, display.SrcPort, display.DstIP, display.DstPort)
			if callID != "" {
				display.VoIPData.CallID = callID

				// For calls with SIP CallIDs (non-synthetic), also query party info
				// This ensures From/To is populated when RTP creates/updates a call
				// that was registered by TCP SIP (which doesn't flow through CallAggregator)
				if !strings.HasPrefix(callID, "rtp-") {
					from, to := tracker.GetCallPartyInfo(callID)
					if from != "" {
						display.VoIPData.From = from
					}
					if to != "" {
						display.VoIPData.To = to
					}
				}
			}
		}

		// If no CallID from SIP, generate synthetic CallID for RTP-only tracking
		// This allows RTP streams to appear in call list even without SIP signaling
		if display.VoIPData != nil && display.VoIPData.CallID == "" && display.VoIPData.SSRC != 0 {
			// Generate synthetic CallID from SSRC
			syntheticCallID := fmt.Sprintf("rtp-%08x", display.VoIPData.SSRC)

			// Try to register endpoints - if they already belong to a real SIP call,
			// use that call ID instead of the synthetic one. This handles race conditions
			// where SIP registers endpoints just before RTP arrives.
			if tracker != nil {
				if realCallID := tracker.RegisterRTPOnlyEndpoints(syntheticCallID, display.SrcIP, display.SrcPort, display.DstIP, display.DstPort); realCallID != "" {
					// Endpoint already belongs to a real SIP call - use that call ID
					display.VoIPData.CallID = realCallID
					logger.Debug("RTP packet assigned to existing SIP call (race recovery)",
						"real_call_id", realCallID,
						"synthetic_would_be", syntheticCallID,
						"src", fmt.Sprintf("%s:%s", display.SrcIP, display.SrcPort),
						"dst", fmt.Sprintf("%s:%s", display.DstIP, display.DstPort))
					atomic.AddInt64(&rtpRaceRecovered, 1)
				} else {
					// New RTP-only call registered
					display.VoIPData.CallID = syntheticCallID
					logger.Debug("RTP-only call created",
						"call_id", syntheticCallID,
						"ssrc", display.VoIPData.SSRC,
						"src", fmt.Sprintf("%s:%s", display.SrcIP, display.SrcPort),
						"dst", fmt.Sprintf("%s:%s", display.DstIP, display.DstPort))
					atomic.AddInt64(&rtpOnlyRegistered, 1)
				}
			} else {
				// No tracker available - just use synthetic
				display.VoIPData.CallID = syntheticCallID
			}
		}

		// For all RTP-only calls (synthetic CallID), ensure From/To are set
		// This handles both newly created calls AND subsequent packets for existing calls
		if display.VoIPData != nil && strings.HasPrefix(display.VoIPData.CallID, "rtp-") {
			// Use IP:port for From/To since RTP-only calls don't have SIP headers
			display.VoIPData.From = fmt.Sprintf("%s:%s", display.SrcIP, display.SrcPort)
			display.VoIPData.To = fmt.Sprintf("%s:%s", display.DstIP, display.DstPort)
			// Mark as RTP-only by setting a special method indicator
			display.VoIPData.Method = "RTP-ONLY"
		}

		if codec, ok := result.Metadata["codec"].(string); ok {
			return codec
		}
		return "RTP stream"

	case "DNS":
		return "DNS Query/Response"

	case "gRPC", "HTTP2":
		return "gRPC/HTTP2"

	case "SSH":
		if versionStr, ok := result.Metadata["version_string"].(string); ok {
			return versionStr
		}
		return "SSH"

	case "DHCP", "BOOTP":
		if msgType, ok := result.Metadata["message_type"].(string); ok {
			return msgType
		}
		return result.Protocol

	case "NTP":
		if mode, ok := result.Metadata["mode"].(string); ok {
			return "NTP " + mode
		}
		return "NTP"

	case "ICMP":
		if typeName, ok := result.Metadata["type_name"].(string); ok {
			info := typeName
			if codeName, ok := result.Metadata["code_name"].(string); ok && codeName != "" {
				info += " - " + codeName
			}
			return info
		}
		return "ICMP"

	case "IGMP":
		return buildIGMPInfo(result)

	case "ARP":
		if op, ok := result.Metadata["operation"].(string); ok {
			if senderIP, ok := result.Metadata["sender_ip"].(string); ok {
				if targetIP, ok := result.Metadata["target_ip"].(string); ok {
					return fmt.Sprintf("%s: %s -> %s", op, senderIP, targetIP)
				}
			}
			return op
		}
		return "ARP"

	case "FTP":
		return buildFTPInfo(result)

	case "SMTP":
		return buildSMTPInfo(result)

	case "MySQL":
		return buildMySQLInfo(result)

	case "PostgreSQL":
		return buildPostgreSQLInfo(result)

	case "SNMP":
		if version, ok := result.Metadata["version"].(string); ok {
			if pduType, ok := result.Metadata["pdu_type"].(string); ok {
				return version + " " + pduType
			}
			return version
		}
		return "SNMP"

	case "Redis":
		if cmd, ok := result.Metadata["command"].(string); ok {
			return cmd
		}
		if msg, ok := result.Metadata["message"].(string); ok {
			return msg
		}
		if respType, ok := result.Metadata["resp_type"].(string); ok {
			return respType
		}
		return "Redis"

	case "MongoDB":
		if opName, ok := result.Metadata["op_name"].(string); ok {
			return opName
		}
		return "MongoDB"

	case "Telnet":
		if iacCount, ok := result.Metadata["iac_count"].(int); ok {
			return fmt.Sprintf("Telnet negotiation (%d IAC)", iacCount)
		}
		return "Telnet"

	case "POP3":
		return buildPOP3Info(result)

	case "IMAP":
		return buildIMAPInfo(result)

	case "OpenVPN":
		if typeName, ok := result.Metadata["type_name"].(string); ok {
			return typeName
		}
		if opcodeName, ok := result.Metadata["opcode_name"].(string); ok {
			return opcodeName
		}
		return "OpenVPN"

	case "WireGuard":
		if typeName, ok := result.Metadata["type_name"].(string); ok {
			return typeName
		}
		return "WireGuard"

	case "L2TP":
		if packetType, ok := result.Metadata["packet_type"].(string); ok {
			if version, ok := result.Metadata["version"].(uint16); ok {
				return fmt.Sprintf("L2TPv%d %s", version, packetType)
			}
			return packetType
		}
		return "L2TP"

	case "PPTP":
		if ctrlType, ok := result.Metadata["control_type_name"].(string); ok {
			return ctrlType
		}
		if category, ok := result.Metadata["category"].(string); ok {
			return category
		}
		return "PPTP"

	case "IKEv2", "IKEv1", "IKE":
		if exchangeName, ok := result.Metadata["exchange_name"].(string); ok {
			if isResp, ok := result.Metadata["is_response"].(bool); ok {
				if isResp {
					return exchangeName + " (response)"
				}
				return exchangeName + " (request)"
			}
			return exchangeName
		}
		if version, ok := result.Metadata["version"].(float64); ok {
			return fmt.Sprintf("IKEv%.1f", version)
		}
		return result.Protocol

	default:
		return result.Protocol
	}
}

// buildIGMPInfo extracts IGMP info from gopacket layer
func buildIGMPInfo(result *signatures.DetectionResult) string {
	// Default IGMP info
	return "IGMP"
}

// buildFTPInfo builds FTP info from metadata
func buildFTPInfo(result *signatures.DetectionResult) string {
	if msgType, ok := result.Metadata["type"].(string); ok {
		switch msgType {
		case "response":
			if code, ok := result.Metadata["code"].(int); ok {
				if msg, ok := result.Metadata["message"].(string); ok {
					return fmt.Sprintf("%d %s", code, msg)
				}
				return fmt.Sprintf("%d", code)
			}
			return "Response"
		case "command":
			if cmd, ok := result.Metadata["command"].(string); ok {
				return cmd
			}
			return "Command"
		}
	}
	return "FTP"
}

// buildSMTPInfo builds SMTP info from metadata
func buildSMTPInfo(result *signatures.DetectionResult) string {
	if msgType, ok := result.Metadata["type"].(string); ok {
		switch msgType {
		case "response":
			if code, ok := result.Metadata["code"].(int); ok {
				return fmt.Sprintf("%d", code)
			}
			return "Response"
		case "command":
			if cmd, ok := result.Metadata["command"].(string); ok {
				return cmd
			}
			return "Command"
		}
	}
	return "SMTP"
}

// buildMySQLInfo builds MySQL info from metadata
func buildMySQLInfo(result *signatures.DetectionResult) string {
	if msgType, ok := result.Metadata["type"].(string); ok {
		switch msgType {
		case "handshake":
			if version, ok := result.Metadata["server_version"].(string); ok {
				return "Handshake: " + version
			}
			return "Handshake"
		case "command":
			if cmdName, ok := result.Metadata["command_name"].(string); ok {
				return cmdName
			}
			return "Command"
		default:
			return msgType
		}
	}
	return "MySQL"
}

// buildPostgreSQLInfo builds PostgreSQL info from metadata
func buildPostgreSQLInfo(result *signatures.DetectionResult) string {
	if _, ok := result.Metadata["type"].(string); ok {
		if msg, ok := result.Metadata["message"].(string); ok {
			return msg
		}
		if msgName, ok := result.Metadata["message_name"].(string); ok {
			return msgName
		}
	}
	return "PostgreSQL"
}

// buildPOP3Info builds POP3 info from metadata
func buildPOP3Info(result *signatures.DetectionResult) string {
	if msgType, ok := result.Metadata["type"].(string); ok {
		if msgType == "response" {
			if status, ok := result.Metadata["status"].(string); ok {
				return status
			}
			return "Response"
		} else if msgType == "command" {
			if cmd, ok := result.Metadata["command"].(string); ok {
				return cmd
			}
			return "Command"
		}
	}
	return "POP3"
}

// buildIMAPInfo builds IMAP info from metadata
func buildIMAPInfo(result *signatures.DetectionResult) string {
	if msgType, ok := result.Metadata["type"].(string); ok {
		if msgType == "response" {
			if respType, ok := result.Metadata["response_type"].(string); ok {
				return respType
			}
			if status, ok := result.Metadata["status"].(string); ok {
				return status
			}
			return "Response"
		} else if msgType == "command" {
			if cmd, ok := result.Metadata["command"].(string); ok {
				return cmd
			}
			return "Command"
		}
	}
	return "IMAP"
}

// metadataToVoIPData converts detector metadata to VoIPMetadata for compatibility
func metadataToVoIPData(metadata map[string]interface{}) *components.VoIPMetadata {
	voipData := &components.VoIPMetadata{
		Headers: make(map[string]string),
	}

	// Convert common fields
	if method, ok := metadata["method"].(string); ok {
		voipData.Method = method
	}
	if from, ok := metadata["from"].(string); ok {
		voipData.From = from
	}
	if to, ok := metadata["to"].(string); ok {
		voipData.To = to
	}
	if callID, ok := metadata["call_id"].(string); ok {
		voipData.CallID = callID
	}
	if user, ok := metadata["from_user"].(string); ok {
		voipData.User = user
	}
	if fromTag, ok := metadata["from_tag"].(string); ok {
		voipData.FromTag = fromTag
	}
	if toTag, ok := metadata["to_tag"].(string); ok {
		voipData.ToTag = toTag
	}

	// SIP response status code (e.g., 200 for "200 OK")
	if statusCode, ok := metadata["status_code"].(string); ok {
		if code, err := strconv.Atoi(statusCode); err == nil {
			voipData.Status = code
		}
	}

	// RTP-specific fields
	if ssrc, ok := metadata["ssrc"].(uint32); ok {
		voipData.SSRC = ssrc
		voipData.IsRTP = true
	}
	if seqNum, ok := metadata["sequence_number"].(uint16); ok {
		voipData.SeqNumber = seqNum
	}
	if codec, ok := metadata["codec"].(string); ok {
		voipData.Codec = codec
	}

	// Convert headers map
	if headers, ok := metadata["headers"].(map[string]string); ok {
		voipData.Headers = headers
	}

	return voipData
}
