package voip

import (
	"bytes"
	"container/list"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector/entrybudget"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/simd"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

const (
	// DefaultMaxSIPIPPairs bounds retained SIP endpoint associations.
	DefaultMaxSIPIPPairs    = 100000
	sipIPPairSweepBatchSize = 1024
)

// sipIPEntry stores the last SIP observation for TTL and oldest-first eviction.
type sipIPEntry struct {
	key       string
	timestamp time.Time
}

// SIPSignature detects SIP (Session Initiation Protocol) traffic
type SIPSignature struct {
	shared                    *entrybudget.Counter
	clock                     *observationclock.Clock
	methods                   []string
	methodsBytes              [][]byte // Byte versions for SIMD matching
	sipIPPairMu               sync.Mutex
	knownSIPIPPairs           map[string]*list.Element
	sipIPPairOrder            *list.List // Oldest last observation first.
	maxSIPIPPairs             int
	sipIPPairTTLEvictions     uint64
	sipIPPairCapEvictions     uint64
	sipIPPairPressureEpisodes uint64
	sipIPPairTTL              time.Duration
}

// NewSIPSignature creates a new SIP signature detector
func NewSIPSignature() *SIPSignature {
	maxPairs, err := (cmdutil.CountSetting{Key: "detector.max_sip_ip_pairs", Environment: "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS", Default: DefaultMaxSIPIPPairs}).Resolve(viper.GetViper(), nil)
	if err != nil {
		panic(err)
	}
	signature, err := NewSIPSignatureWithLimit(maxPairs)
	if err != nil {
		panic(err)
	}
	return signature
}

// NewSIPSignatureWithLimit owns an explicit finite endpoint-pair capacity.
func NewSIPSignatureWithLimit(maxPairs int) (*SIPSignature, error) {
	if maxPairs <= 0 {
		return nil, fmt.Errorf("detector.max_sip_ip_pairs must be positive")
	}

	methods := append([]string(nil), sharedsip.RequestMethods[:]...)
	methods = append(methods, "SIP/2.0")

	// Pre-convert methods to byte slices for SIMD matching
	methodsBytes := make([][]byte, len(methods))
	for i, m := range methods {
		methodsBytes[i] = []byte(m)
	}

	return &SIPSignature{
		clock:           observationclock.NewLive(nil),
		methods:         methods,
		methodsBytes:    methodsBytes,
		sipIPPairTTL:    30 * time.Minute,
		knownSIPIPPairs: make(map[string]*list.Element),
		sipIPPairOrder:  list.New(),
		maxSIPIPPairs:   maxPairs,
	}, nil
}

// SetObservationClock binds this signature to its detector before publication.
// Retained pairs from a prior timeline must never survive owner replacement.
func (s *SIPSignature) SetObservationClock(clock *observationclock.Clock) {
	if clock == nil {
		panic("nil detector observation clock")
	}
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	if s.clock == clock {
		return
	}
	s.shared.Release(uint64(len(s.knownSIPIPPairs)))
	s.clock = clock
	s.knownSIPIPPairs = make(map[string]*list.Element)
	s.sipIPPairOrder.Init()
}

func (s *SIPSignature) Name() string {
	return "SIP Detector"
}

func (s *SIPSignature) Protocols() []string {
	return []string{"SIP"}
}

func (s *SIPSignature) Priority() int {
	return 150 // High priority for VoIP
}

func (s *SIPSignature) Layer() signatures.LayerType {
	return signatures.LayerApplication
}

func (s *SIPSignature) Detect(ctx *signatures.DetectionContext) *signatures.DetectionResult {
	if len(ctx.Payload) < 8 {
		// For TCP RST/FIN with no payload, check if this IP pair has carried SIP before.
		// In IMS/VoLTE, ESP-NULL tunnels SIP-over-TCP sessions; the TCP teardown packet
		// has no SIP payload but belongs to the same SIP signalling path.
		if ctx.Transport == "TCP" && ctx.Packet != nil {
			if tcp, ok := ctx.Packet.TransportLayer().(*layers.TCP); ok && (tcp.RST || tcp.FIN) {
				if s.isKnownSIPIPPairScoped(ctx.CorrelationNamespace, ctx.SrcIP, ctx.DstIP) && hasDSCPEF(ctx.Packet) {
					return &signatures.DetectionResult{
						Protocol:    "SIP",
						Confidence:  signatures.ConfidenceLow,
						Metadata:    map[string]interface{}{"type": "tcp_teardown"},
						ShouldCache: false,
					}
				}
			}
		}
		return nil
	}

	// Preserve the standard-method SIMD fast path, then recognize bounded RFC
	// extension-method start lines. An unlisted method is still SIP signaling.
	matchedMethod := ""
	for i, methodBytes := range s.methodsBytes {
		if len(ctx.Payload) >= len(methodBytes) && simd.BytesEqual(ctx.Payload[:len(methodBytes)], methodBytes) {
			matchedMethod = s.methods[i]
			break
		}
	}
	if matchedMethod == "" {
		line := ctx.Payload
		if len(line) > 1024 {
			line = line[:1024]
		}
		end := bytes.IndexByte(line, '\n')
		if end < 0 || !sharedsip.IsStartLine(string(bytes.TrimSuffix(line[:end], []byte{'\r'}))) {
			return nil
		}
		fields := bytes.Fields(line[:end])
		matchedMethod = string(fields[0])
	}
	event, err := sharedsip.Parse(ctx.Payload, sharedsip.ParseOptions{})
	if err != nil {
		return nil
	}
	metadata := s.metadataFromEvent(event)

	// Extract SDP info (media ports and connection IP) for RTP correlation
	sdpInfo := s.extractSDPInfo(string(event.SDP))
	if len(sdpInfo.MediaPorts) > 0 {
		// Store in flow context for RTP correlation
		if ctx.Flow != nil {
			ctx.Flow.UpdateState(func(state interface{}) interface{} {
				sipState, _ := state.(*SIPFlowState)
				if sipState == nil {
					sipState = &SIPFlowState{MediaPorts: make([]uint16, 0)}
				}
				if callID, ok := metadata["call_id"].(string); ok {
					sipState.CallID = callID
				}
				// Register RTP and implicit RTCP (RTP+1) ports once.
				for _, port := range sdpInfo.MediaPorts {
					for _, candidate := range []uint16{port, port + 1} {
						found := false
						for _, existing := range sipState.MediaPorts {
							if existing == candidate {
								found = true
								break
							}
						}
						if !found {
							sipState.MediaPorts = append(sipState.MediaPorts, candidate)
						}
					}
				}
				return sipState
			})

			metadata["media_ports"] = sdpInfo.MediaPorts
			// Store connection IP for RTP endpoint registration
			if sdpInfo.ConnectionIP != "" {
				metadata["media_ip"] = sdpInfo.ConnectionIP
			}
		}
	}

	// Calculate confidence
	confidence := s.calculateConfidence(ctx, metadata)

	// Check if we're on standard SIP port for confidence boost
	portFactor := signatures.PortBasedConfidence(ctx.SrcPort, []uint16{5060, 5061})
	if portFactor < 1.0 {
		portFactor = signatures.PortBasedConfidence(ctx.DstPort, []uint16{5060, 5061})
	}
	confidence = signatures.AdjustConfidenceByContext(confidence, map[string]float64{
		"port": portFactor,
	})

	// Record the observed standard or extension method.
	metadata["matched_method"] = matchedMethod

	// Record this IP pair as a known SIP endpoint pair for future TCP teardown correlation.
	s.recordSIPIPPairScoped(ctx.CorrelationNamespace, ctx.SrcIP, ctx.DstIP)

	return &signatures.DetectionResult{
		Protocol:    "SIP",
		Confidence:  confidence,
		Metadata:    metadata,
		ShouldCache: true,
	}
}

// normalizeSIPIPPair returns a canonical key for an IP pair, direction-independent.
func normalizeSIPIPPair(ip1, ip2 string) string {
	if ip1 <= ip2 {
		return ip1 + "|" + ip2
	}
	return ip2 + "|" + ip1
}

// recordSIPIPPair stores or refreshes a known pair. Taking time under the lock
// keeps observation order consistent with the eviction list across goroutines.
func (s *SIPSignature) recordSIPIPPair(srcIP, dstIP string) {
	s.recordSIPIPPairScoped("", srcIP, dstIP)
}

func (s *SIPSignature) recordSIPIPPairScoped(namespace, srcIP, dstIP string) {
	key := signatures.ScopedLookupKey(namespace, normalizeSIPIPPair(srcIP, dstIP))
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	now := s.clock.Now()
	if element := s.knownSIPIPPairs[key]; element != nil && !now.Before(element.Value.(*sipIPEntry).timestamp.Add(s.sipIPPairTTL)) {
		s.removeSIPIPPairLocked(element)
		s.sipIPPairTTLEvictions++
	}
	if element, ok := s.knownSIPIPPairs[key]; ok {
		element.Value.(*sipIPEntry).timestamp = now
		s.sipIPPairOrder.MoveToBack(element)
		return
	}
	if len(s.knownSIPIPPairs) >= s.maxSIPIPPairs {
		oldest := s.sipIPPairOrder.Front()
		if !now.Before(oldest.Value.(*sipIPEntry).timestamp.Add(s.sipIPPairTTL)) {
			s.sipIPPairTTLEvictions++
		} else {
			s.sipIPPairCapEvictions++
			s.sipIPPairPressureEpisodes++
		}
		s.removeSIPIPPairLocked(oldest)
	}
	if !s.shared.Acquire() {
		s.sipIPPairPressureEpisodes++
		return
	}
	s.knownSIPIPPairs[key] = s.sipIPPairOrder.PushBack(&sipIPEntry{key: key, timestamp: now})
}

// isKnownSIPIPPair checks TTL without refreshing the last SIP observation.
func (s *SIPSignature) isKnownSIPIPPair(srcIP, dstIP string) bool {
	return s.isKnownSIPIPPairScoped("", srcIP, dstIP)
}

func (s *SIPSignature) isKnownSIPIPPairScoped(namespace, srcIP, dstIP string) bool {
	key := signatures.ScopedLookupKey(namespace, normalizeSIPIPPair(srcIP, dstIP))
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	element, ok := s.knownSIPIPPairs[key]
	if !ok {
		return false
	}
	if !s.clock.Now().Before(element.Value.(*sipIPEntry).timestamp.Add(s.sipIPPairTTL)) {
		s.removeSIPIPPairLocked(element)
		s.sipIPPairTTLEvictions++
		return false
	}
	return true
}

func (s *SIPSignature) removeSIPIPPairLocked(element *list.Element) {
	s.shared.Release(1)
	delete(s.knownSIPIPPairs, element.Value.(*sipIPEntry).key)
	s.sipIPPairOrder.Remove(element)
}

// SweepSIPIPPairs is called by the detector's background cleanup. Each call
// removes at most 1,024 expired pairs. Observation ordering lets it stop at the
// first live pair; no map scan or rotation through live entries is needed.
func (s *SIPSignature) SweepSIPIPPairs() int {
	s.sipIPPairMu.Lock()
	clock := s.clock
	s.sipIPPairMu.Unlock()
	return s.sweepSIPIPPairs(clock.Now(), sipIPPairSweepBatchSize)
}

func (s *SIPSignature) sweepSIPIPPairs(now time.Time, limit int) int {
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	removed := 0
	for removed < limit {
		oldest := s.sipIPPairOrder.Front()
		if oldest == nil || now.Before(oldest.Value.(*sipIPEntry).timestamp.Add(s.sipIPPairTTL)) {
			break
		}
		s.removeSIPIPPairLocked(oldest)
		s.sipIPPairTTLEvictions++
		removed++
	}
	return removed
}

// SIPIPPairTelemetry is a bounded snapshot of the SIP signature's retained pairs.
// Entries and MaxEntries are gauges; eviction counters are cumulative for the
// signature lifetime and are not reset by reads.
type SIPIPPairTelemetry struct {
	PressureEpisodes uint64
	Entries          uint64
	MaxEntries       uint64
	TTLEvictions     uint64
	CapEvictions     uint64
}

// SIPIPPairTelemetry returns a consistent snapshot without scanning entries.
func (s *SIPSignature) SIPIPPairTelemetry() SIPIPPairTelemetry {
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	return SIPIPPairTelemetry{
		Entries:          uint64(len(s.knownSIPIPPairs)),
		MaxEntries:       uint64(s.maxSIPIPPairs),
		TTLEvictions:     s.sipIPPairTTLEvictions,
		CapEvictions:     s.sipIPPairCapEvictions,
		PressureEpisodes: s.sipIPPairPressureEpisodes,
	}
}

// SIPIPPairStats preserves the diagnostic map API. Runtime telemetry uses the
// typed snapshot above so counters reach capture heartbeats and node status.
func (s *SIPSignature) SIPIPPairStats() map[string]interface{} {
	stats := s.SIPIPPairTelemetry()
	return map[string]interface{}{
		"entries":           int(stats.Entries),
		"max_entries":       int(stats.MaxEntries),
		"ttl_evictions":     stats.TTLEvictions,
		"cap_evictions":     stats.CapEvictions,
		"pressure_episodes": stats.PressureEpisodes,
	}
}

// hasDSCPEF reports whether the packet carries DSCP Expedited Forwarding marking
// (traffic class / TOS byte == 0xb8, i.e. DSCP 46 with ECN bits clear).
// VoIP signalling and media are standardly marked EF; general-purpose TCP traffic
// (HTTP, SSH, …) is not, so this greatly reduces false positives when classifying
// TCP teardowns on known SIP IP pairs.
func hasDSCPEF(pkt gopacket.Packet) bool {
	if netLayer := pkt.NetworkLayer(); netLayer != nil {
		switch net := netLayer.(type) {
		case *layers.IPv4:
			return net.TOS == 0xb8
		case *layers.IPv6:
			return net.TrafficClass == 0xb8
		}
	}
	return false
}

// extractMetadata extracts SIP-specific metadata from the payload
func (s *SIPSignature) extractMetadata(payload string) map[string]interface{} {
	event, err := sharedsip.Parse([]byte(payload), sharedsip.ParseOptions{})
	if err != nil {
		return map[string]interface{}{}
	}
	return s.metadataFromEvent(event)
}

func (s *SIPSignature) metadataFromEvent(event sharedsip.SIPEvent) map[string]interface{} {
	metadata := make(map[string]interface{})
	metadata["first_line"] = event.StartLine
	if event.Method == "RESPONSE" {
		metadata["type"] = "response"
		metadata["status_code"] = fmt.Sprint(event.ResponseCode)
		parts := strings.SplitN(event.StartLine, " ", 3)
		if len(parts) >= 3 {
			metadata["reason"] = parts[2]
		}
	} else {
		metadata["type"] = "request"
		metadata["method"] = event.Method
	}
	metadata["from"], metadata["from_user"], metadata["from_tag"] = event.From, event.FromUser, event.FromTag
	metadata["to"], metadata["to_user"], metadata["to_tag"] = event.To, event.ToUser, event.ToTag
	metadata["call_id"], metadata["cseq"] = event.CallID, event.Headers["cseq"]
	if via := event.Headers["via"]; via != "" {
		metadata["via"] = via
	}
	if contact := event.Headers["contact"]; contact != "" {
		metadata["contact"] = contact
	}
	if ua := event.Headers["user-agent"]; ua != "" {
		metadata["user_agent"] = ua
	}
	metadata["headers"] = event.Headers

	return metadata
}

// calculateConfidence determines confidence level based on SIP indicators
func (s *SIPSignature) calculateConfidence(ctx *signatures.DetectionContext, metadata map[string]interface{}) float64 {
	indicators := []signatures.Indicator{}

	// Method/response indicator (very strong)
	indicators = append(indicators, signatures.Indicator{
		Name:       "sip_method",
		Weight:     0.5,
		Confidence: signatures.ConfidenceVeryHigh,
	})

	// Has Call-ID header (strong indicator)
	if _, ok := metadata["call_id"]; ok {
		indicators = append(indicators, signatures.Indicator{
			Name:       "has_call_id",
			Weight:     0.3,
			Confidence: signatures.ConfidenceHigh,
		})
	}

	// Has From/To headers (strong indicator)
	if _, ok := metadata["from"]; ok {
		indicators = append(indicators, signatures.Indicator{
			Name:       "has_from",
			Weight:     0.2,
			Confidence: signatures.ConfidenceHigh,
		})
	}

	// Has valid SIP structure
	if headers, ok := metadata["headers"].(map[string]string); ok && len(headers) > 0 {
		indicators = append(indicators, signatures.Indicator{
			Name:       "has_headers",
			Weight:     0.2,
			Confidence: signatures.ConfidenceMedium,
		})
	}

	return signatures.ScoreDetection(indicators)
}

// Helper functions

func splitLines(s string) []string {
	// Use bytes.Split for better performance (stdlib is optimized)
	lines := strings.Split(s, "\r\n")
	if len(lines) == 1 {
		// Try splitting by \n only
		lines = strings.Split(s, "\n")
	}

	// Filter out empty lines
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			filtered = append(filtered, line)
		}
	}
	return filtered
}

func extractUserFromURI(uri string) string {
	// Extract username from SIP URI: "Alicent <sip:alicent@domain.com>"
	start := strings.Index(uri, "sip:")
	if start == -1 {
		return ""
	}
	start += 4

	end := strings.Index(uri[start:], "@")
	if end == -1 {
		return ""
	}

	return uri[start : start+end]
}

func extractTagFromHeader(header string) string {
	return sharedsip.Tag(header)
}

// SDPInfo contains parsed SDP information for RTP correlation
type SDPInfo struct {
	MediaPorts   []uint16
	ConnectionIP string // From c= line
}

// extractSDPInfo extracts RTP media ports and connection IP from SDP
func (s *SIPSignature) extractSDPInfo(payload string) SDPInfo {
	info := SDPInfo{
		MediaPorts: make([]uint16, 0),
	}

	lines := strings.Split(payload, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)

		// SDP connection line: c=IN IP4 10.0.0.5
		// Format: c=<nettype> <addrtype> <connection-address>
		if strings.HasPrefix(line, "c=") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				// parts[0] = "c=IN"
				// parts[1] = "IP4" or "IP6"
				// parts[2] = IP address (may have TTL suffix like /127)
				ip := parts[2]
				// Remove TTL suffix if present (e.g., "224.2.1.1/127" -> "224.2.1.1")
				if idx := strings.Index(ip, "/"); idx > 0 {
					ip = ip[:idx]
				}
				// Only use non-zero IPs
				if ip != "0.0.0.0" && ip != "" {
					info.ConnectionIP = ip
				}
			}
		}

		// SDP media lines: m=audio 49170 RTP/AVP 0
		// Format: m=<media> <port> <proto> <fmt>
		if strings.HasPrefix(line, "m=") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				// parts[0] = "m=audio" or "m=video"
				// parts[1] = port number
				// parts[2] = protocol (RTP/AVP, etc.)

				// Extract port from parts[1]
				var port int
				if _, err := fmt.Sscanf(parts[1], "%d", &port); err == nil {
					if port > 0 && port <= 65535 {
						info.MediaPorts = append(info.MediaPorts, uint16(port))
					}
				}
			}
		}
	}

	return info
}

// extractSDPMediaPorts extracts RTP media ports from SDP (Session Description Protocol)
// embedded in SIP messages
// Deprecated: Use extractSDPInfo for full SDP parsing including connection IP
func (s *SIPSignature) extractSDPMediaPorts(payload string) []uint16 {
	return s.extractSDPInfo(payload).MediaPorts
}

// SetEntryBudget is configured before publication by a scoped detector owner.
func (s *SIPSignature) SetEntryBudget(counter *entrybudget.Counter) {
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	if len(s.knownSIPIPPairs) != 0 {
		panic("cannot replace an active SIP entry budget")
	}
	s.shared = counter
}
func (s *SIPSignature) ClearSIPIPPairs() {
	s.sipIPPairMu.Lock()
	defer s.sipIPPairMu.Unlock()
	s.shared.Release(uint64(len(s.knownSIPIPPairs)))
	clear(s.knownSIPIPPairs)
	s.sipIPPairOrder.Init()
}
