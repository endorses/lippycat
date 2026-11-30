package radius

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
	"unsafe"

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

// CaptureProcessor owns validation and bounded association for native capture
// domains and explicitly reserved historical pass owners.
// Process must run before selection, including for nonmatching competitors.
type CaptureProcessor struct {
	lastReport              time.Time
	boundary                clockdomain.CaptureBoundary
	boundaryKnown           bool
	nowKnown                bool
	now                     time.Time
	liveNow                 func() time.Time
	mu                      sync.Mutex
	ingress                 *Ingress
	replayIngress           *Ingress
	replayOwners            map[string]*captureReplayOwner
	replayOwnerPeak         int
	retiredReplayValidation ValidationStats
	domainFailed            [clockdomain.Count]bool
	correlator              *Correlator
	matcher                 ObservationMatcher
	newIngress              func(CaptureScope, ...uint16) (*Ingress, error)
}

func NewCaptureProcessor(scope CaptureScope, ports ...uint16) (*CaptureProcessor, error) {
	return NewCaptureProcessorWithConfig(scope, CorrelatorConfig{}, ports...)
}

// NewLiveCaptureProcessor keeps live retention on the supplied local clock.
// Explicit replay domains served by the same capture owner still use file time.
// The default time.Now retains Go's monotonic reading for elapsed durations.
func NewLiveCaptureProcessor(scope CaptureScope, config CorrelatorConfig, ports ...uint16) (*CaptureProcessor, error) {
	p, err := NewCaptureProcessorWithConfig(scope, config, ports...)
	if err != nil {
		return nil, err
	}
	p.liveNow = config.Now
	if p.liveNow == nil {
		p.liveNow = time.Now
	}
	return p, nil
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

func (p *CaptureProcessor) Process(packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, namespace ...AssociationNamespace) *Observation {
	return p.processDomain(clockdomain.Live, packet, linkType, sourceID, matcher, "", false, true, namespace...)
}

// ProcessDomain accepts an explicitly known packet timestamp, including Go-zero.
// Source progress may be supplied separately with AdvanceDomain before selection.
func (p *CaptureProcessor) ProcessDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, namespace ...AssociationNamespace) *Observation {
	return p.processDomain(domain, packet, linkType, sourceID, matcher, "", true, true, namespace...)
}

// ProcessUnclockedDomain preserves direct selection but prevents an untimed
// packet from seeding or inheriting transaction authority.
func (p *CaptureProcessor) ProcessUnclockedDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, namespace ...AssociationNamespace) *Observation {
	return p.processDomain(domain, packet, linkType, sourceID, matcher, "", true, false, namespace...)
}

// ProcessLiveCapture checks the source-owned epoch at the same lock boundary
// as correlation. Unstamped callers keep timestamp-based fencing when unambiguous.
func (p *CaptureProcessor) ProcessLiveCapture(packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, epoch string, timestampExplicit bool, namespace ...AssociationNamespace) *Observation {
	return p.processDomain(clockdomain.Live, packet, linkType, sourceID, matcher, epoch, timestampExplicit, true, namespace...)
}

func (p *CaptureProcessor) processDomain(domain clockdomain.Domain, packet gopacket.Packet, linkType layers.LinkType, sourceID string, matcher ObservationMatcher, epoch string, explicit, known bool, namespace ...AssociationNamespace) *Observation {
	if p == nil || packet == nil || !nativeClockDomain(domain) {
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
	if sourceID == "" {
		sourceID = observation.Scope.SourceID
	}
	if sourceID == "" {
		sourceID = "unknown"
	}
	observation.Scope.SourceID = sourceID
	if len(namespace) == 1 {
		observation.associationNamespace = namespace[0]
	} else if len(namespace) > 1 {
		observation.associationNamespace = AssociationNamespace{explicit: true}
	}
	if matcher != nil {
		_, _, observation.Direct = matcher.MatchRADIUSObservation(observation)
	}
	if domain == clockdomain.Live && !p.allowsLiveObservation(epoch, observation.Capture.Timestamp, known) {
		observation.Association.Status = AssociationMissing
		return observation
	}
	if !known {
		return p.correlator.ProcessUnclockedDomain(domain, observation)
	}
	at := packet.Metadata().Timestamp
	if domain == clockdomain.Live && p.liveNow != nil {
		receipt := p.liveNow()
		if explicit || !at.IsZero() {
			p.advancePhysicalTime(at)
		} else if p.nowKnown {
			at = p.now
		} else {
			// The compatibility path for a timestamp-less live input uses
			// local receipt time. An explicitly supplied Go-zero stays zero.
			at = receipt
		}
		return p.correlator.processLiveCapture(observation, at, explicit, p.now, receipt)
	}
	if !explicit {
		p.advancePhysicalTime(at)
		if p.now.IsZero() {
			p.now = time.Now()
		}
		at = p.now
	}
	return p.correlator.ProcessDomain(domain, observation, at)
}

func (p *CaptureProcessor) advancePhysicalTime(at time.Time) {
	if !p.nowKnown || at.After(p.now) {
		p.now, p.nowKnown = at, true
	}
}

func (p *CaptureProcessor) allowsLiveObservation(epoch string, at time.Time, known bool) bool {
	if !p.boundaryKnown {
		return true
	}
	if p.boundary.Generation == 0 {
		return at.After(p.boundary.At) // Preserve explicit zero in the timestamp-only API.
	}
	return p.boundary.Allows(epoch, at, known)
}

func (p *CaptureProcessor) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logStats()
	p.correlator.Close()
	for _, owner := range p.replayOwners {
		p.retiredReplayValidation = addValidationStats(p.retiredReplayValidation, owner.ingress.Snapshot())
	}
	p.replayOwners = nil
	p.replayOwnerPeak = 0
}

func (p *CaptureProcessor) Stats() (ValidationStats, CorrelatorStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	validation := addValidationStats(addValidationStats(p.ingress.Snapshot(), p.replayIngress.Snapshot()), p.retiredReplayValidation)
	for _, owner := range p.replayOwners {
		validation = addValidationStats(validation, owner.ingress.Snapshot())
	}
	return validation, p.correlator.Stats()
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
	if p.boundaryKnown && !boundary.After(p.boundary.At) {
		return nil
	}
	return p.resetCaptureBoundary(clockdomain.CaptureBoundary{At: boundary})
}

// AdvanceCaptureBoundary rotates only live state. A failed allocation leaves
// that generation closed and a duplicate notification can retry it.
func (p *CaptureProcessor) AdvanceCaptureBoundary(boundary clockdomain.CaptureBoundary) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if boundary.Generation < p.boundary.Generation || boundary.Generation == 0 {
		return nil
	}
	if boundary.Generation == p.boundary.Generation {
		p.boundary.CompleteActivation(boundary)
		if !p.domainFailed[clockdomain.Live] {
			return nil
		}
		boundary = p.boundary
	}
	return p.resetCaptureBoundary(boundary)
}

func (p *CaptureProcessor) resetCaptureBoundary(boundary clockdomain.CaptureBoundary) error {
	ingress, err := p.newIngress(p.ingress.Scope(), p.ingress.ports...)
	if err != nil {
		p.correlator.ResetDomain(clockdomain.Live)
		if boundary.Generation != 0 {
			p.boundary, p.boundaryKnown = boundary, true
		}
		p.domainFailed[clockdomain.Live] = true
		return fmt.Errorf("rotate RADIUS live capture epoch: %w", err)
	}
	p.logStats()
	p.correlator.ResetDomainStats(clockdomain.Live)
	p.ingress, p.boundary, p.boundaryKnown = ingress, boundary, true
	p.now, p.nowKnown = time.Time{}, false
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
	p.AdvanceCaptureObservation(domain, at, true)
}

// AdvanceCaptureObservation ages live associations on source progress even when
// the record has no observation timestamp. Untimed replay never advances time.
func (p *CaptureProcessor) AdvanceCaptureObservation(domain clockdomain.Domain, at time.Time, known bool) {
	if p == nil || !nativeClockDomain(domain) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if domain == clockdomain.Live && p.liveNow != nil {
		// Untyped capture progress carries no checked source epoch. Only a
		// validated original can establish ordering for later RADIUS records.
		p.correlator.advanceLiveCapture(p.liveNow())
		return
	} else if !known {
		return
	}
	p.correlator.AdvanceDomain(domain, at)
}

// ResetDomain retires correlation state after its accepted source prefix drains.
func (p *CaptureProcessor) ResetDomain(domain clockdomain.Domain) error {
	if p == nil {
		return nil
	}
	if !nativeClockDomain(domain) {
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
		p.boundary = clockdomain.CaptureBoundary{}
	} else {
		p.replayIngress = replacement
	}
	p.domainFailed[domain] = false
	return nil
}

func addValidationStats(a, b ValidationStats) ValidationStats {
	return ValidationStats{Valid: a.Valid + b.Valid, Fragmented: a.Fragmented + b.Fragmented, Malformed: a.Malformed + b.Malformed, Unsupported: a.Unsupported + b.Unsupported}
}

// captureReplayOwner keeps one file pass's decoder identity stable independently
// of the native replay domain. Correlator reserves its complete wrapper allowance
// before this ingress or its copied ports are allocated.
type captureReplayOwner struct {
	handle  *ReplayOwner
	ingress *Ingress
}

// LookupReplayOwner returns only an existing active owner. It reserves no
// resources and does not advance ingress, correlation clocks or counters.
func (p *CaptureProcessor) LookupReplayOwner(identity string) *ReplayOwner {
	if p == nil || identity == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.replayOwners[identity]
	if entry == nil {
		return nil
	}
	p.correlator.mu.Lock()
	defer p.correlator.mu.Unlock()
	if !p.correlator.validOwner(entry.handle) {
		return nil
	}
	return entry.handle
}

// AcquireReplayOwner returns the charged owner for one ingress continuity and
// physical pass identity. Files and interfaces within the pass share its clock.
// Identity must come from the local source owner, never act as authorization.
func (p *CaptureProcessor) AcquireReplayOwner(identity string) (*ReplayOwner, error) {
	if p == nil || identity == "" {
		return nil, errors.New("RADIUS replay owner identity is required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if owner := p.replayOwners[identity]; owner != nil {
		return owner.handle, nil
	}
	descriptors := int64(unsafe.Sizeof(captureReplayOwner{})+unsafe.Sizeof(Ingress{})+unsafe.Sizeof(IDGenerator{})) + 64
	if int64(len(p.ingress.ports)) > (math.MaxInt64-descriptors)/2 {
		return nil, errors.New("RADIUS replay owner port allocation overflows")
	}
	extra := descriptors + int64(len(p.ingress.ports))*2
	owner, err := p.correlator.newReplayOwner(identity, extra)
	if err != nil {
		return nil, err
	}
	ingress, err := p.newIngress(p.ingress.Scope(), p.ingress.ports...)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create RADIUS replay ingress: %w", err), p.correlator.RetireReplayOwner(owner))
	}
	if p.replayOwners == nil {
		p.replayOwners = make(map[string]*captureReplayOwner)
	}
	p.replayOwners[owner.Identity()] = &captureReplayOwner{handle: owner, ingress: ingress}
	p.replayOwnerPeak = max(p.replayOwnerPeak, len(p.replayOwners))
	return owner, nil
}

// AdvanceReplayOwner advances a file pass without consulting wall time or
// another owner's clock, including progress from unrelated selected records.
func (p *CaptureProcessor) AdvanceReplayOwner(owner *ReplayOwner, at time.Time) error {
	if p == nil || owner == nil {
		return errors.New("RADIUS replay owner is required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry := p.replayOwners[owner.Identity()]; entry == nil || entry.handle != owner {
		return errors.New("RADIUS replay owner is not active on this capture processor")
	}
	return p.correlator.AdvanceReplayOwner(owner, at)
}

// ProcessReplayOwner analyzes a known-time file record without learning task or
// filter evidence. Retention advances only through AdvanceReplayOwner. The
// file's observation identity survives native-domain reset.
func (p *CaptureProcessor) ProcessReplayOwner(owner *ReplayOwner, packet gopacket.Packet, linkType layers.LinkType, sourceID string, namespace ...AssociationNamespace) (*Observation, error) {
	return p.processReplayOwner(owner, packet, linkType, sourceID, true, namespace...)
}

// ProcessUnclockedReplayOwner prevents an untimed record from seeding or
// inheriting a request, while retaining truthful raw observational analysis.
func (p *CaptureProcessor) ProcessUnclockedReplayOwner(owner *ReplayOwner, packet gopacket.Packet, linkType layers.LinkType, sourceID string, namespace ...AssociationNamespace) (*Observation, error) {
	return p.processReplayOwner(owner, packet, linkType, sourceID, false, namespace...)
}

func (p *CaptureProcessor) processReplayOwner(owner *ReplayOwner, packet gopacket.Packet, linkType layers.LinkType, sourceID string, known bool, namespace ...AssociationNamespace) (*Observation, error) {
	if p == nil || owner == nil || packet == nil {
		return nil, errors.New("RADIUS replay owner and packet are required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.replayOwners[owner.Identity()]
	if entry == nil || entry.handle != owner {
		return nil, errors.New("RADIUS replay owner is not active on this capture processor")
	}
	if !captureCandidate(packet, entry.ingress.ports) {
		return nil, nil
	}
	observation, outcome, err := entry.ingress.Observe(packet.Data(), linkType, packet.Metadata().CaptureInfo)
	if err != nil {
		if outcome == "" {
			return nil, fmt.Errorf("observe RADIUS replay input: %w", err)
		}
		// Invalid protocol candidates are accounted by ingress validation.
		return nil, nil
	}
	observation.Scope.SourceID = sourceID
	if len(namespace) == 1 {
		observation.associationNamespace = namespace[0]
	} else if len(namespace) > 1 {
		observation.associationNamespace = AssociationNamespace{explicit: true}
	}
	return p.correlator.processReplayOwner(owner, observation, packet.Metadata().Timestamp, known, false)
}

// RetireReplayOwner releases an owner's clock, correlation state, ingress and
// lookup backing after the caller joins its source and every queued consumer.
// It is not safe to retire on disconnect before accepted source work drains.
func (p *CaptureProcessor) RetireReplayOwner(owner *ReplayOwner) error {
	if p == nil || owner == nil {
		return errors.New("RADIUS replay owner is required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	identity := owner.Identity()
	if err := p.correlator.RetireReplayOwner(owner); err != nil {
		return err
	}
	if entry := p.replayOwners[identity]; entry != nil && entry.handle == owner {
		p.retiredReplayValidation = addValidationStats(p.retiredReplayValidation, entry.ingress.Snapshot())
		delete(p.replayOwners, identity)
	}
	if len(p.replayOwners) == 0 {
		p.replayOwners = nil
		p.replayOwnerPeak = 0
	} else if len(p.replayOwners)*2 < p.replayOwnerPeak {
		compact := make(map[string]*captureReplayOwner, len(p.replayOwners))
		for key, entry := range p.replayOwners {
			compact[key] = entry
		}
		p.replayOwners = compact
		p.replayOwnerPeak = len(compact)
	}
	return nil
}
