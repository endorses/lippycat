package radius

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ObservationMatcher keeps protocol attribution separate from generic filter IDs.
type ObservationMatcher interface {
	MatchRADIUSObservation(*Observation) (bool, []string, []AttributionReference)
	RADIUSEvidenceCurrent(AttributionReference) bool
}

// CaptureProcessor owns validation and bounded association for one capture epoch.
// Process must run before selection, including for nonmatching competitors.
type CaptureProcessor struct {
	lastReport    time.Time
	boundary      time.Time
	boundaryKnown bool
	nowKnown      bool
	now           time.Time
	mu            sync.Mutex
	ingress       *Ingress
	replayIngress *Ingress
	domainFailed  [clockdomain.Count]bool
	correlator    *Correlator
	matcher       ObservationMatcher
	newIngress    func(CaptureScope, ...uint16) (*Ingress, error)
}

func NewCaptureProcessor(scope CaptureScope, ports ...uint16) (*CaptureProcessor, error) {
	return NewCaptureProcessorWithConfig(scope, CorrelatorConfig{}, ports...)
}

// NewCaptureProcessorWithConfig applies bounded transaction policy at capture ingress.
func NewCaptureProcessorWithConfig(scope CaptureScope, config CorrelatorConfig, ports ...uint16) (*CaptureProcessor, error) {
	if scope.OperatorScope == "" {
		scope.OperatorScope = "local"
	}
	if scope.ProfileRevision == "" {
		scope.ProfileRevision = "unconfigured"
	}
	ingress, err := NewIngress(scope, ports...)
	if err != nil {
		return nil, err
	}
	replayIngress, err := NewIngress(scope, ports...)
	if err != nil {
		return nil, err
	}
	p := &CaptureProcessor{ingress: ingress, replayIngress: replayIngress, newIngress: NewIngress}
	config.Now = func() time.Time { return p.now }
	config.EvidenceCurrent = func(ref AttributionReference) bool { return p.matcher != nil && p.matcher.RADIUSEvidenceCurrent(ref) }
	p.correlator, err = NewCorrelator(config)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *CaptureProcessor) Process(packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher) *Observation {
	return p.processDomain(clockdomain.Live, packet, linkType, sourceID, matcher, false, true)
}

// ProcessDomain accepts an explicitly known packet timestamp, including Go-zero.
// Source progress may be supplied separately with AdvanceDomain before selection.
func (p *CaptureProcessor) ProcessDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher) *Observation {
	return p.processDomain(domain, packet, linkType, sourceID, matcher, true, true)
}

// ProcessUnclockedDomain preserves direct selection but prevents an untimed
// packet from seeding or inheriting transaction authority.
func (p *CaptureProcessor) ProcessUnclockedDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher) *Observation {
	return p.processDomain(domain, packet, linkType, sourceID, matcher, true, false)
}
func (p *CaptureProcessor) processDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, explicit, known bool) *Observation {
	if p == nil || packet == nil || !domain.Valid() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.domainFailed[domain] {
		return nil
	}
	if !captureCandidate(packet, p.ingress.ports) {
		return nil
	}
	defer func() {
		if time.Since(p.lastReport) >= time.Minute {
			p.logStats()
			p.lastReport = time.Now()
		}
	}()
	p.matcher = matcher
	defer func() { p.matcher = nil }()
	ingress := p.ingress
	if domain == clockdomain.Replay {
		ingress = p.replayIngress
	}
	observation, _, err := ingress.Observe(packet.Data(), linkType, packet.Metadata().CaptureInfo)
	if err != nil {
		return nil
	}
	at := packet.Metadata().Timestamp
	if !explicit {
		if !p.nowKnown || at.After(p.now) {
			p.now, p.nowKnown = at, true
		}
		if p.now.IsZero() {
			p.now = time.Now()
		}
		at = p.now
	}
	if sourceID == "" {
		sourceID = observation.Scope.SourceID
	}
	if sourceID == "" {
		sourceID = "unknown"
	}
	observation.Scope.SourceID = sourceID
	if matcher != nil {
		_, _, observation.Direct = matcher.MatchRADIUSObservation(observation)
	}
	if domain == clockdomain.Live && p.boundaryKnown && !observation.Capture.Timestamp.After(p.boundary) {
		observation.Association.Status = AssociationMissing
		return observation
	}
	if !known {
		return p.correlator.ProcessUnclockedDomain(domain, observation)
	}
	return p.correlator.ProcessDomain(domain, observation, at)
}

func (p *CaptureProcessor) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logStats()
	p.correlator.Close()
}

func (p *CaptureProcessor) Stats() (ValidationStats, CorrelatorStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return addValidationStats(p.ingress.Snapshot(), p.replayIngress.Snapshot()), p.correlator.Stats()
}

// AdvanceBoundary starts a fresh epoch after a live capture configuration change.
// Queued packets from before the boundary retain direct selection but cannot seed
// or inherit association across the capture gap.
func (p *CaptureProcessor) AdvanceBoundary(boundary time.Time) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.boundaryKnown && !boundary.After(p.boundary) {
		return nil
	}
	ingress, err := p.newIngress(p.ingress.Scope(), p.ingress.ports...)
	if err != nil {
		p.correlator.ResetDomain(clockdomain.Live)
		p.domainFailed[clockdomain.Live] = true
		return fmt.Errorf("rotate RADIUS live capture epoch: %w", err)
	}
	p.logStats()
	p.correlator.ResetDomainStats(clockdomain.Live)
	p.ingress, p.boundary, p.boundaryKnown = ingress, boundary, true
	p.domainFailed[clockdomain.Live] = false
	p.lastReport = time.Time{}
	return nil
}

// captureCandidate avoids charging unrelated traffic to RADIUS validation.
// Noninitial UDP fragments have no visible ports and are conservatively counted
// as fragmented candidates; they never expose identities or seed association.
func captureCandidate(packet gopacket.Packet, ports []uint16) bool {
	if udp, ok := packet.TransportLayer().(*layers.UDP); ok {
		return servicePort(uint16(udp.SrcPort), ports) || servicePort(uint16(udp.DstPort), ports)
	}
	for _, layer := range packet.Layers() {
		switch ip := layer.(type) {
		case *layers.IPv4:
			if ip.Protocol != layers.IPProtocolUDP {
				return false
			}
			if ip.FragOffset != 0 {
				return true
			}
			if len(ip.Payload) >= 4 {
				return servicePort(binary.BigEndian.Uint16(ip.Payload[:2]), ports) || servicePort(binary.BigEndian.Uint16(ip.Payload[2:4]), ports)
			}
		case *layers.IPv6Fragment:
			if ip.NextHeader == layers.IPProtocolUDP {
				return true
			}
		}
	}
	return false
}

// IsCaptureCandidate identifies traffic needing RADIUS validation or a safe
// rejection summary; it never establishes that a message is valid.
func IsCaptureCandidate(packet gopacket.Packet, ports ...uint16) bool {
	return packet != nil && captureCandidate(packet, ports)
}

// logStats exposes epoch-local counters at shutdown and capture-boundary rotation.
func (p *CaptureProcessor) logStats() {
	for domain := clockdomain.Live; domain < clockdomain.Count; domain++ {
		ingress, name := p.ingress, "live"
		if domain == clockdomain.Replay {
			ingress, name = p.replayIngress, "replay"
		}
		v, c := ingress.Snapshot(), p.correlator.DomainStats(domain)
		if v == (ValidationStats{}) {
			continue
		}
		scope := ingress.Scope()
		logger.Info("RADIUS capture counters", "clock_domain", name, "scope", scope.OperatorScope, "epoch", fmt.Sprintf("%x", scope.Epoch), "origin", scope.OriginNodeID, "source", scope.SourceID,
			"valid", v.Valid, "malformed", v.Malformed, "fragmented", v.Fragmented, "unsupported", v.Unsupported,
			"requests", c.Requests, "matched_requests", c.MatchedRequests, "correlated_responses", c.Unique,
			"unmatched_responses", c.Missing, "ambiguous_responses", c.Ambiguous, "expired_responses", c.Expired,
			"incompatible_responses", c.Incompatible, "capacity_suppressed_responses", c.CapacitySuppressed,
			"stale_references", c.StaleReferences, "state_exhaustion", c.CapacityLosses)
	}
}

// CombineMatchers preserves independent ordinary and task attribution groups.
func CombineMatchers(a, b ObservationMatcher) ObservationMatcher {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return combinedMatcher{a, b}
}

type combinedMatcher struct{ a, b ObservationMatcher }

func (m combinedMatcher) MatchRADIUSObservation(o *Observation) (bool, []string, []AttributionReference) {
	am, ai, ar := m.a.MatchRADIUSObservation(o)
	bm, bi, br := m.b.MatchRADIUSObservation(o)
	return am || bm, append(append([]string(nil), ai...), bi...), append(cloneReferences(ar), cloneReferences(br)...)
}
func (m combinedMatcher) RADIUSEvidenceCurrent(r AttributionReference) bool {
	return m.a.RADIUSEvidenceCurrent(r) || m.b.RADIUSEvidenceCurrent(r)
}

// AdvanceDomain advances a source clock independently of protocol selection.
func (p *CaptureProcessor) AdvanceDomain(domain clockdomain.Domain, at time.Time) {
	if p == nil || !domain.Valid() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.correlator.AdvanceDomain(domain, at)
}

// ResetDomain retires correlation state after its accepted source prefix drains.
func (p *CaptureProcessor) ResetDomain(domain clockdomain.Domain) error {
	if p == nil {
		return nil
	}
	if !domain.Valid() {
		return fmt.Errorf("invalid RADIUS clock domain")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logStats()
	// Detach old authority before an epoch allocation can fail. A failed domain
	// remains closed to observations until a successful reset establishes it anew.
	p.correlator.ResetDomainStats(domain)
	p.domainFailed[domain] = true
	ingress := p.ingress
	if domain == clockdomain.Replay {
		ingress = p.replayIngress
	}
	replacement, err := p.newIngress(ingress.Scope(), ingress.ports...)
	if err != nil {
		return fmt.Errorf("rotate RADIUS clock domain epoch: %w", err)
	}
	if domain == clockdomain.Live {
		p.ingress = replacement
		p.nowKnown, p.boundaryKnown = false, false
	} else {
		p.replayIngress = replacement
	}
	p.domainFailed[domain] = false
	return nil
}

func addValidationStats(a, b ValidationStats) ValidationStats {
	return ValidationStats{Valid: a.Valid + b.Valid, Fragmented: a.Fragmented + b.Fragmented, Malformed: a.Malformed + b.Malformed, Unsupported: a.Unsupported + b.Unsupported}
}
