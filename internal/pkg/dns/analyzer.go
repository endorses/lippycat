package dns

import (
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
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
	clock     *observationclock.Clock
}

// NewAnalyzer creates a shared DNS analyzer.
func NewAnalyzer(detectTunneling bool) *Analyzer {
	analyzer := &Analyzer{parser: NewParser()}
	if detectTunneling {
		analyzer.tunneling = NewTunnelingDetector(DefaultTunnelingConfig())
	}
	return analyzer
}

// NewAnalyzerWithObservationClock owns state on the capture retention timeline.
// Replay owners have no wall-clock janitor; live cleanup samples the same clock.
func NewAnalyzerWithObservationClock(enabled bool, clock *observationclock.Clock) *Analyzer {
	if clock == nil {
		clock = observationclock.NewLive(nil)
	}
	a := &Analyzer{parser: NewParser(), clock: clock}
	if enabled {
		a.tunneling = a.newTunnelingDetector()
	}
	return a
}
func (a *Analyzer) newTunnelingDetector() *TunnelingDetector {
	cfg := DefaultTunnelingConfig()
	if a.clock != nil {
		cfg.DisableJanitor = a.clock.Replay()
		cfg.Now = a.clock.Now
		cfg.ExpireAtDeadline = true
	}
	return NewTunnelingDetector(cfg)
}

// AdvanceObservation expires evidence before unrelated or rejected raw records.
func (a *Analyzer) AdvanceObservation(at time.Time) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.clock == nil || a.stopped {
		return
	}
	now := a.clock.Advance(at)
	if a.tunneling != nil {
		a.tunneling.Expire(now)
	}
}

// ProcessPacket parses and analyzes one packet. It returns nil when the packet
// does not contain a valid DNS message.
func (a *Analyzer) ProcessPacket(packet gopacket.Packet) *types.DNSMetadata {
	if packet == nil {
		return nil
	}
	if packet.Metadata() != nil {
		a.AdvanceObservation(packet.Metadata().Timestamp)
	}
	metadata := a.parser.Parse(packet)
	var at time.Time
	known := packet.Metadata() != nil
	if known {
		at = packet.Metadata().Timestamp
	}
	a.AnalyzeMetadata(metadata, at, known)
	return metadata
}

// AnalyzeMetadata enriches a validated completed message without reparsing its
// bytes. Native framing owners call it once per message, including messages
// spanning multiple originals. The existing detector owns its separate bounds;
// enrichment supplies no packet selection or correlation authority.
func (a *Analyzer) AnalyzeMetadata(metadata *types.DNSMetadata, at time.Time, known bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	eligible := a.boundary.IsZero() || known && at.After(a.boundary)
	if metadata != nil && a.tunneling != nil && !a.stopped && eligible {
		if a.clock == nil {
			a.tunneling.Analyze(metadata)
		} else {
			a.tunneling.AnalyzeAt(metadata, "", "", a.clock.Now())
		}
	}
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
		a.tunneling = a.newTunnelingDetector()
	}
	a.boundary = boundary
}
