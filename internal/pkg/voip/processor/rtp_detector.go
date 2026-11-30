package processor

import (
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"net"
	"strconv"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// detectRTP checks if a UDP packet is RTP for a tracked call.
func (p *Processor) detectRTP(packet gopacket.Packet, udp *layers.UDP, nativeReplay ...bool) *ProcessResult {
	return p.detectRTPInEnvelope(packet, udp, nil, nativeReplay...)
}

func (p *Processor) detectRTPInEnvelope(packet gopacket.Packet, udp *layers.UDP, envelope *pipeline.PacketEnvelope, nativeReplay ...bool) *ProcessResult {
	scope := ""
	if envelope != nil {
		var err error
		scope, err = p.correlationKey(envelope)
		if err != nil {
			return nil
		}
	}
	p.cleanupExpiredCalls()
	// Check if the destination or source port is tracked
	// Use numeric port values to avoid service name suffixes (e.g., "20000(dnp)")
	dstPort := strconv.Itoa(int(udp.DstPort))
	srcPort := strconv.Itoa(int(udp.SrcPort))

	// Extract IP addresses for IP:PORT endpoint lookups
	var dstIP, srcIP string
	if netLayer := packet.NetworkLayer(); netLayer != nil {
		dstIP = netLayer.NetworkFlow().Dst().String()
		srcIP = netLayer.NetworkFlow().Src().String()
	}

	// Match only on IP:PORT endpoints. Port-only matching is intentionally
	// disabled — on busy networks ports get reused across unrelated calls and
	// a port-only fallback stamps the wrong CallID on RTP from a different
	// host. SDP carries the c= connection address; we require it.
	// Validate RTP header
	payload := udp.Payload
	if !isValidRTP(payload) {
		return nil
	}
	sourceEndpoint, destinationEndpoint := "", ""
	if srcIP != "" {
		sourceEndpoint = net.JoinHostPort(srcIP, srcPort)
	}
	if dstIP != "" {
		destinationEndpoint = net.JoinHostPort(dstIP, dstPort)
	}
	resolution := p.resolveCaptureMedia(sourceEndpoint, destinationEndpoint, scope)
	callID := resolution.CallID
	key := resolution.PrivateCallKey
	if key == "" {
		key = callID
	}
	var callIDs []string
	qualified := resolution.Status == callregistry.MediaResolved && p.locallyQualifiedKey(key)
	if resolution.Status == callregistry.MediaResolved && qualified {
		if !packet.Metadata().Timestamp.IsZero() || len(nativeReplay) > 0 && nativeReplay[0] {
			p.touchCalls([]string{key}, packet.Metadata().Timestamp)
		} else {
			p.touchCalls([]string{key})
		}
		callIDs = []string{callID}
	}

	// Extract RTP header fields
	rtpMeta := extractRTPMetadata(payload)

	// The tap publishes this annotation as the packet's metadata even when
	// central protocol detection does not recognize the RTP payload.
	pbMetadata := &data.PacketMetadata{
		SrcIp: srcIP, DstIp: dstIP,
		SrcPort: uint32(udp.SrcPort), DstPort: uint32(udp.DstPort),
		Transport: "udp", Rtp: rtpMeta,
	}
	if callID != "" {
		pbMetadata.Sip = &data.SIPMetadata{CallId: callID}
	}

	return &ProcessResult{
		IsVoIP:           true,
		LocalSIPSelected: qualified,
		PacketType:       PacketTypeRTP,
		CallID:           callID,
		CorrelationKey:   scope,
		CallLifetime:     resolution.Lifetime,
		CallIDs:          callIDs,
		MediaResolution:  resolution,
		Metadata:         pbMetadata,
	}
}

// isValidRTP checks if a payload looks like a valid RTP packet.
func isValidRTP(payload []byte) bool {
	// Minimum RTP header size is 12 bytes
	if len(payload) < 12 {
		return false
	}

	// Check RTP version (must be 2)
	version := (payload[0] >> 6) & 0x03
	return version == 2
}

// extractRTPMetadata extracts RTP header fields from payload.
func extractRTPMetadata(payload []byte) *data.RTPMetadata {
	if len(payload) < 12 {
		return nil
	}

	payloadType := payload[1] & 0x7F
	sequence := uint32(payload[2])<<8 | uint32(payload[3])
	timestamp := uint32(payload[4])<<24 | uint32(payload[5])<<16 | uint32(payload[6])<<8 | uint32(payload[7])
	ssrc := uint32(payload[8])<<24 | uint32(payload[9])<<16 | uint32(payload[10])<<8 | uint32(payload[11])

	return &data.RTPMetadata{
		Ssrc:        ssrc,
		PayloadType: uint32(payloadType),
		Sequence:    sequence,
		Timestamp:   timestamp,
	}
}

// extractRTPPortsFromSDP extracts IP:PORT RTP endpoints from an SDP body.
// Media lines without an accompanying c= connection address are skipped —
// port-only entries cause false correlations on busy networks where the same
// RTP port is reused across unrelated calls.
func extractRTPPortsFromSDP(body string, limits ...int) []string {
	limit := DefaultConfig().MaxEndpointsPerCall
	if len(limits) > 0 && limits[0] > 0 {
		limit = limits[0]
	}
	return sdpEndpointKeys(sharedsip.ParseSDPResult(body, limit))
}

func sdpEndpointKeys(parsed sharedsip.SDPResult) []string {
	result := make([]string, 0, len(parsed.Endpoints))
	for _, endpoint := range parsed.Endpoints {
		result = append(result, endpoint.Address.String())
	}
	return result
}

func (p *Processor) parseSDPEndpointKeys(body string) []string {
	parsed := sharedsip.ParseSDPResult(body, p.config.MaxEndpointsPerCall)
	p.sdpParseCounters.Observe(parsed)
	return sdpEndpointKeys(parsed)
}

// SDPParseStats reports bounded parse diagnostics for this processor only.
func (p *Processor) SDPParseStats() sharedsip.SDPParseStats { return p.sdpParseCounters.Snapshot() }

// isValidPort validates that a string represents a valid port number.
func isValidPort(portStr string) bool {
	if portStr == "" {
		return false
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}

	return port >= 1 && port <= 65535
}
