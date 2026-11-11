//go:build hunter || all

package dns

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"time"
)

// Import layers for link type constant

// PacketForwarder is the interface for forwarding packets (used by hunter).
type PacketForwarder interface {
	Forward(pktInfo capture.PacketInfo) error
}

// Processor processes DNS packets for hunter mode.
type Processor struct {
	parser    *Parser
	tracker   *QueryTracker
	tunneling *TunnelingDetector
	forwarder PacketForwarder

	// Filtering
	domainPatterns []string // Domain patterns to match (glob-style)
}

// ProcessorConfig holds configuration for the DNS processor.
type ProcessorConfig struct {
	// DomainPatterns are glob-style patterns to match (e.g., "*.example.com")
	DomainPatterns []string

	// TrackQueries enables query/response correlation
	TrackQueries bool

	// DetectTunneling enables DNS tunneling detection
	DetectTunneling bool

	// TunnelingConfig is the tunneling detection configuration
	TunnelingConfig TunnelingConfig
}

// DefaultProcessorConfig returns the default processor configuration.
func DefaultProcessorConfig() ProcessorConfig {
	return ProcessorConfig{
		TrackQueries:    true,
		DetectTunneling: true,
		TunnelingConfig: DefaultTunnelingConfig(),
	}
}

// NewProcessor creates a new DNS packet processor.
func NewProcessor(forwarder PacketForwarder, config ProcessorConfig) (*Processor, error) {
	if err := validateDomainPatterns(config.DomainPatterns); err != nil {
		return nil, err
	}
	p := &Processor{
		parser:         NewParser(),
		forwarder:      forwarder,
		domainPatterns: config.DomainPatterns,
	}

	if config.TrackQueries {
		var err error
		p.tracker, err = NewQueryTracker(DefaultTrackerConfig())
		if err != nil {
			return nil, fmt.Errorf("initialize DNS processor query tracking: %w", err)
		}
	}

	if config.DetectTunneling {
		p.tunneling = NewTunnelingDetector(config.TunnelingConfig)
	}

	return p, nil
}

// ProcessPacket processes a DNS packet.
// Returns true if the packet was forwarded, false otherwise.
func (p *Processor) ProcessPacket(pktInfo capture.PacketInfo) bool {
	packet := pktInfo.Packet

	// Check for network and transport layers
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return false
	}

	// Only process UDP/TCP
	var srcPort, dstPort uint16
	switch layer := packet.TransportLayer().(type) {
	case *layers.UDP:
		srcPort = uint16(layer.SrcPort)
		dstPort = uint16(layer.DstPort)
	case *layers.TCP:
		srcPort = uint16(layer.SrcPort)
		dstPort = uint16(layer.DstPort)
	default:
		return false
	}

	// Check if this looks like DNS (port 53)
	if srcPort != DNSPort && dstPort != DNSPort {
		// Not standard DNS port, skip
		return false
	}

	// Parse DNS
	metadata := p.parser.Parse(packet)
	if p.tracker != nil {
		p.tracker.ObserveCaptureInfo(pktInfo, metadata)
	}
	if metadata == nil {
		logger.Debug("Failed to parse DNS packet")
		return false
	}

	// Apply domain filters if configured
	if len(p.domainPatterns) > 0 && !p.matchesDomainPattern(metadata.QueryName) {
		logger.Debug("DNS query does not match domain patterns",
			"query", metadata.QueryName)
		return false
	}

	// Analyze for tunneling
	if p.tunneling != nil {
		p.tunneling.Analyze(metadata)
	}

	// Forward the packet
	if p.forwarder != nil {
		if err := p.forwarder.Forward(pktInfo); err != nil {
			logger.Debug("Failed to forward DNS packet", "error", err)
			return false
		}
	}

	logger.Debug("Processed DNS packet",
		"query", metadata.QueryName,
		"type", metadata.QueryType,
		"response", metadata.IsResponse)

	return true
}

// matchesDomainPattern checks if a domain matches any configured pattern.
// Uses filtering.MatchAnyDomainGlob for case-insensitive glob pattern matching.
func (p *Processor) matchesDomainPattern(domain string) bool {
	return filtering.MatchAnyDomainGlob(p.domainPatterns, domain)
}

// createPacketDisplay creates a PacketDisplay from packet info and metadata.
func (p *Processor) createPacketDisplay(pktInfo capture.PacketInfo, metadata *types.DNSMetadata) *types.PacketDisplay {
	packet := pktInfo.Packet

	var srcIP, dstIP, srcPort, dstPort string

	if netLayer := packet.NetworkLayer(); netLayer != nil {
		flow := netLayer.NetworkFlow()
		srcIP = flow.Src().String()
		dstIP = flow.Dst().String()
	}

	if transLayer := packet.TransportLayer(); transLayer != nil {
		flow := transLayer.TransportFlow()
		srcPort = flow.Src().String()
		dstPort = flow.Dst().String()
	}

	return &types.PacketDisplay{
		Timestamp: packet.Metadata().Timestamp,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   srcPort,
		DstPort:   dstPort,
		Protocol:  "DNS",
		Length:    len(packet.Data()),
		Info:      formatDNSInfo(metadata),
		RawData:   packet.Data(),
		NodeID:    "Local",
		Interface: pktInfo.Interface,
		DNSData:   metadata,
		LinkType:  layers.LinkTypeEthernet, // Default to Ethernet
	}
}

// Stats returns processor statistics.
func (p *Processor) Stats() ProcessorStats {
	stats := ProcessorStats{}
	if p.tracker != nil {
		trackerStats := p.tracker.Stats()
		stats.PendingQueries = trackerStats.PendingQueries
		stats.Correlation = trackerStats.Correlation
		stats.TCP = trackerStats.TCP
		stats.RetainedBytes = trackerStats.RetainedBytes
	}
	return stats
}

// ProcessorStats holds processor statistics.
type ProcessorStats struct {
	Correlation    CorrelationStats
	TCP            TCPTrackerStats
	RetainedBytes  uint64
	PendingQueries int
}

// Stop stops the processor and releases resources.
func (p *Processor) Stop() {
	if p.tracker != nil {
		p.tracker.Stop()
	}
	if p.tunneling != nil {
		p.tunneling.Stop()
	}
}

// Advance expires idle query evidence using the capture owner's observation or
// capture-mapped live clock. Replay callers must not pass current wall time.
// Transport reconnects do not reset this capture-owned tracker.
func (p *Processor) Advance(at time.Time) {
	if p.tracker != nil {
		p.tracker.Advance(at)
	}
}
