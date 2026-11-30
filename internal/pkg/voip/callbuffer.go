package voip

import (
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// CallBuffer holds packets for a call until filter decision is made
type CallBuffer struct {
	sipRetention         *sipretention.Owner
	stateRetention       *sipretention.Lease
	sipCapacityRetention *sipretention.Lease
	rtpCapacityRetention *sipretention.Lease
	rtpRetention         []*sipretention.Lease
	mu                   sync.RWMutex
	callID               string
	pendingOwner         callregistry.Lifetime // Registry lifetime when this pre-decision buffer was opened.
	sipPackets           []BufferedSIPPacket   // Buffered SIP packets and their single-parse results
	rtpPackets           []gopacket.Packet     // Buffered RTP packets
	metadata             *CallMetadata         // Extracted SIP headers
	filterChecked        bool                  // Whether filter match was evaluated
	matched              bool                  // Whether call matches filter
	createdAt            time.Time
	rtpPortLimit         int
	rtpPorts             []string        // RTP ports for this call
	interfaceName        string          // Interface where packets were captured
	linkType             layers.LinkType // Link type for PCAP writing (e.g., Ethernet, Linux cooked, raw IP)
}

// BufferedSIPPacket keeps a SIP packet aligned with the typed result produced
// when it first entered the shared parser/selection path.
type BufferedSIPPacket struct {
	Retention       *sipflow.RetainedResult
	packetRetention *sipretention.Lease
	Packet          gopacket.Packet
	Result          pipeline.SIPResult
}

// CallMetadata contains extracted SIP header information
type CallMetadata struct {
	CorrelationKey    string `json:"-"`
	From              string
	To                string
	FromTag           string // SIP From tag parameter (for dialog correlation)
	ToTag             string // SIP To tag parameter (for dialog correlation)
	PAssertedIdentity string
	CallID            string
	Method            string
	CSeqMethod        string // CSeq header method token (recovers a response's transaction method)
	CSeqNumber        uint64
	ViaBranch         string
	MediaPorts        []uint32
	ResponseCode      uint32 // SIP response code (e.g., 200, 180, 486)
	SDPBody           string // For RTP port extraction
}

// NewCallBuffer creates a new call buffer
func NewCallBuffer(callID string, endpointLimits ...int) *CallBuffer {
	limit := DefaultConfig().MaxEndpointsPerCall
	if len(endpointLimits) > 0 && endpointLimits[0] > 0 {
		limit = endpointLimits[0]
	}
	return &CallBuffer{
		callID:       callID,
		rtpPortLimit: limit,
		sipPackets:   make([]BufferedSIPPacket, 0, 10),
		rtpPackets:   make([]gopacket.Packet, 0, 100),
		createdAt:    time.Now(),
		rtpPorts:     make([]string, 0, 2),
	}
}

// AddSIPPacket adds a SIP packet to the buffer
func (cb *CallBuffer) AddSIPPacket(packet gopacket.Packet) {
	cb.AddSIPResult(packet, pipeline.SIPResult{})
}

// AddSIPResult adds a SIP packet together with its shared pipeline result.
func (cb *CallBuffer) AddSIPResult(packet gopacket.Packet, result pipeline.SIPResult) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.sipPackets = append(cb.sipPackets, BufferedSIPPacket{Packet: packet, Result: result})
}

// AddRTPPacket adds an RTP packet to the buffer
func (cb *CallBuffer) AddRTPPacket(packet gopacket.Packet) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.rtpPackets = append(cb.rtpPackets, packet)
}

// GetAllPackets returns all buffered packets (SIP + RTP) without consuming them.
// Callers that flush the buffer downstream must use DrainPackets instead,
// otherwise a later flush re-emits packets that were already handled.
func (cb *CallBuffer) GetAllPackets() []gopacket.Packet {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.getAllPacketsLocked()
}

func (cb *CallBuffer) getAllPacketsLocked() []gopacket.Packet {
	all := make([]gopacket.Packet, 0, len(cb.sipPackets)+len(cb.rtpPackets))
	for _, buffered := range cb.sipPackets {
		all = append(all, buffered.Packet)
	}
	all = append(all, cb.rtpPackets...)
	return all
}

// DrainTypedPackets returns typed SIP entries separately from RTP packets and
// empties both buffers. The split preserves SIP result alignment without
// reparsing packets when a call becomes selected.
func (cb *CallBuffer) DrainTypedPackets() ([]BufferedSIPPacket, []gopacket.Packet) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	sip := append([]BufferedSIPPacket(nil), cb.sipPackets...)
	rtp := append([]gopacket.Packet(nil), cb.rtpPackets...)
	cb.sipPackets = cb.sipPackets[:0]
	cb.rtpPackets = cb.rtpPackets[:0]
	return sip, rtp
}

// DrainPackets returns all buffered packets (SIP + RTP) and empties the buffer.
// Draining is what makes a flush idempotent: once a call is matched its packets
// are handed to the caller exactly once, and every subsequent packet for that
// call is written directly rather than accumulating for another flush.
func (cb *CallBuffer) DrainPackets() []gopacket.Packet {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	all := cb.getAllPacketsLocked()
	cb.sipPackets = cb.sipPackets[:0]
	cb.rtpPackets = cb.rtpPackets[:0]
	return all
}

// IsRTPPort checks if a port belongs to this call's RTP stream
func (cb *CallBuffer) IsRTPPort(port string) bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.isRTPPortLocked(port)
}

func (cb *CallBuffer) isRTPPortLocked(port string) bool {
	for _, p := range cb.rtpPorts {
		if p == port {
			return true
		}
	}
	return false
}

// AddRTPPort retains a bounded diagnostic association. Exact endpoints can
// displace port-only candidates at capacity, but never another exact endpoint.
// This index cannot authorize output; the registry owns media attribution.
func (cb *CallBuffer) AddRTPPort(port string) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if port == "" {
		return false
	}
	if cb.isRTPPortLocked(port) {
		return true
	}
	if len(cb.rtpPorts) < cb.rtpPortLimit {
		cb.rtpPorts = append(cb.rtpPorts, strings.Clone(port))
		return true
	}
	if strings.Contains(port, ":") {
		for i, existing := range cb.rtpPorts {
			if !strings.Contains(existing, ":") {
				cb.rtpPorts[i] = strings.Clone(port)
				return true
			}
		}
	}
	return false
}

// GetCallID returns the call ID
func (cb *CallBuffer) GetCallID() string {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.callID
}

// GetMetadata returns the call metadata
func (cb *CallBuffer) GetMetadata() *CallMetadata {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.metadata
}

// SetMetadata sets the call metadata
func (cb *CallBuffer) SetMetadata(metadata *CallMetadata) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.metadata = metadata
}

// IsFilterChecked returns whether filter has been evaluated
func (cb *CallBuffer) IsFilterChecked() bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.filterChecked
}

// IsMatched returns whether call matched the filter
func (cb *CallBuffer) IsMatched() bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.matched
}

// SetFilterResult sets the filter evaluation result
func (cb *CallBuffer) SetFilterResult(matched bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.filterChecked = true
	cb.matched = matched
}

// GetAge returns the age of the buffer
func (cb *CallBuffer) GetAge() time.Duration {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return time.Since(cb.createdAt)
}

// GetPacketCount returns the total number of buffered packets
func (cb *CallBuffer) GetPacketCount() int {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return len(cb.sipPackets) + len(cb.rtpPackets)
}

// SetInterfaceName sets the interface name for this call's packets
func (cb *CallBuffer) SetInterfaceName(name string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.interfaceName = name
}

// GetInterfaceName returns the interface name for this call's packets
func (cb *CallBuffer) GetInterfaceName() string {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.interfaceName
}

// SetLinkType sets the link type for this call's packets
func (cb *CallBuffer) SetLinkType(linkType layers.LinkType) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.linkType = linkType
}

// GetLinkType returns the link type for this call's packets
func (cb *CallBuffer) GetLinkType() layers.LinkType {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return cb.linkType
}
