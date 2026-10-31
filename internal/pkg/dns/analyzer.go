package dns

import (
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// Analyzer parses DNS packets and optionally applies stateful tunneling
// detection. It returns domain metadata; topology adapters own transport
// conversion.
type Analyzer struct {
	mu        sync.RWMutex
	boundary  time.Time
	stopped   bool
	parser    *Parser
	tunneling *TunnelingDetector
}

// NewAnalyzer creates a shared DNS analyzer.
func NewAnalyzer(detectTunneling bool) *Analyzer {
	analyzer := &Analyzer{parser: NewParser()}
	if detectTunneling {
		analyzer.tunneling = NewTunnelingDetector(DefaultTunnelingConfig())
	}
	return analyzer
}

// ProcessPacket parses and analyzes one packet. It returns nil when the packet
// does not contain a valid DNS message.
func (a *Analyzer) ProcessPacket(packet gopacket.Packet) *types.DNSMetadata {
	if packet == nil {
		return nil
	}
	metadata := a.parser.Parse(packet)
	a.mu.RLock()
	defer a.mu.RUnlock()
	eligible := a.boundary.IsZero() || packet.Metadata() != nil && packet.Metadata().Timestamp.After(a.boundary)
	if metadata != nil && a.tunneling != nil && !a.stopped && eligible {
		a.tunneling.Analyze(metadata)
	}
	return metadata
}

// GetSuspiciousDomains returns domains whose tunneling score meets threshold.
func (a *Analyzer) GetSuspiciousDomains(threshold float64, limit int) []TunnelingReport {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.tunneling == nil {
		return nil
	}
	return a.tunneling.GetSuspiciousDomains(threshold, limit)
}

// Stop releases stateful analyzer resources.
func (a *Analyzer) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	if a.tunneling != nil {
		a.tunneling.Stop()
	}
}

// AdvanceBoundary separates evidence across an actual capture-source gap.
// Transport replacement alone does not advance this boundary. Queued packets
// captured at or before it may still supply parsed metadata, but cannot seed
// the replacement detector. Existing live-clock and default limit policy stays
// unchanged; this does not add DNS transaction tracking or TCP framing.
func (a *Analyzer) AdvanceBoundary(boundary time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || !boundary.After(a.boundary) {
		return
	}
	if a.tunneling != nil {
		a.tunneling.Stop()
		a.tunneling = NewTunnelingDetector(DefaultTunnelingConfig())
	}
	a.boundary = boundary
}
