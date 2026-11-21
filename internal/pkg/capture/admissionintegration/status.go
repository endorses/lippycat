package admissionintegration

import (
	"math"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"sync"
	"time"
)

type sessionTelemetry struct {
	mu          sync.Mutex
	counters    func(mediaadmission.DomainID) (mediaadmission.KernelCounterSnapshot, error)
	stop        func() error
	done        chan struct{}
	samples     []mediaadmission.ShadowSample
	next        int
	evidence    mediaadmission.EvidenceStats
	diagnostics *mediaadmission.Diagnostics
	correlator  *mediaadmission.ShadowCorrelator
	// Only maintenance owns raw loss baselines. Status sampling never consumes
	// them; the fixed configured-domain set bounds this map's cardinality.
	maintenanceMu sync.Mutex
	kernelLoss    map[mediaadmission.DomainID]kernelLossBaseline
	clock         *sessionClock
	last          map[mediaadmission.DomainID]mediaadmission.State
}

type kernelLossBaseline struct {
	epoch string
	cells []mediaadmission.KernelCounterCell
	gap   bool
}

// validKernelCounters verifies the private raw reason-11 representation before
// it can supply continuity. Backend enforces the fixed PossibleCPU layout.
func validKernelCounters(snapshot mediaadmission.KernelCounterSnapshot) bool {
	if snapshot.CounterEpoch == "" || len(snapshot.EvidenceLost) == 0 {
		return false
	}
	var total uint64
	var saturated bool
	for _, cell := range snapshot.EvidenceLost {
		if cell.Overflow > 1 || cell.Overflow != 0 && cell.Value != math.MaxUint64 {
			return false
		}
		next, overflow := counterutil.Sum(total, cell.Value)
		total, saturated = next, saturated || overflow || cell.Overflow != 0
	}
	return total == snapshot.Counters[11] && saturated == snapshot.EvidenceLostSaturated && (!saturated || snapshot.CountersSaturated)
}

func (s *Session) Status() mediaadmission.Snapshot {
	if s == nil {
		return mediaadmission.Snapshot{}
	}
	result := mediaadmission.Snapshot{Enabled: s.Config.Enabled, ConfiguredMode: s.Config.Mode, FailurePolicy: s.Config.FailurePolicy, EndpointCapacity: s.Config.EndpointCapacity}
	var kernelEpoch string
	var kernelCells int
	var kernelLost uint64
	var kernelSaturated bool
	kernelComplete := s.Controller != nil && s.telemetry != nil && s.telemetry.counters != nil
	if s.Controller != nil {
		for _, scope := range s.Controller.Status() {
			if scope.Reason != "" {
				scope.Reason = "admission synchronization failed"
			}
			t := mediaadmission.ScopeTelemetry{ScopeStatus: scope}
			if s.telemetry != nil && s.telemetry.counters != nil {
				snapshot, err := s.telemetry.counters(scope.Domain)
				t.CounterReadFailed = err != nil || !validKernelCounters(snapshot)
				if !t.CounterReadFailed {
					t.Counters = snapshot.Counters
					t.DecisionCounterEpoch = snapshot.CounterEpoch
					t.DecisionCountersSaturated = snapshot.CountersSaturated
					t.KernelLossSaturated = snapshot.EvidenceLostSaturated
					var overflow bool
					kernelLost, overflow = counterutil.Sum(kernelLost, snapshot.Counters[11])
					kernelSaturated = kernelSaturated || overflow || snapshot.EvidenceLostSaturated
					if kernelEpoch == "" {
						kernelEpoch = snapshot.CounterEpoch
						kernelCells = len(snapshot.EvidenceLost)
					} else if kernelEpoch != snapshot.CounterEpoch || kernelCells != len(snapshot.EvidenceLost) {
						kernelComplete = false
					}
				}
			} else {
				t.CounterReadFailed = true
			}
			kernelComplete = kernelComplete && !t.CounterReadFailed
			result.Scopes = append(result.Scopes, t)
		}
	} else {
		result.Scopes = []mediaadmission.ScopeTelemetry{{ScopeStatus: mediaadmission.ScopeStatus{State: mediaadmission.StateDisabled}}}
	}
	if s.Metadata != nil {
		result.Metadata = s.Metadata.Stats()
	}
	if s.telemetry != nil {
		s.telemetry.mu.Lock()
		result.Evidence = s.telemetry.evidence
		s.telemetry.mu.Unlock()
		result.Media = s.telemetry.diagnostics.Snapshot(time.Now())
		result.Evidence.ClockCounterEpoch, result.Evidence.ClockReadErrors, result.Evidence.ClockCountersSaturated = s.telemetry.clock.snapshot()
		if result.Evidence.ClockReadErrors != 0 {
			result.Evidence.Incomplete = true
		}
		if s.telemetry.correlator != nil {
			result.Shadow = s.telemetry.correlator.Snapshot()
			if result.Shadow.Incomplete != 0 {
				result.Evidence.Incomplete = true
			}
		}
	}
	for _, scope := range result.Scopes {
		if scope.CounterReadFailed {
			result.Evidence.Incomplete = true
		}
		if scope.Counters[11] > 0 {
			result.Evidence.Incomplete = true
		}
	}
	result.Evidence.KernelLost = kernelLost
	result.Evidence.KernelCountersSaturated = kernelSaturated
	result.Evidence.KernelCounterEpoch = ""
	if kernelComplete && len(result.Scopes) != 0 {
		result.Evidence.KernelCounterEpoch = kernelEpoch
	} else if kernelEpoch != "" {
		result.Evidence.Incomplete = true
	}
	return result
}
func (s *Session) ShadowEvidence() []mediaadmission.ShadowSample {
	if s.telemetry == nil {
		return nil
	}
	s.telemetry.mu.Lock()
	defer s.telemetry.mu.Unlock()
	n := len(s.telemetry.samples)
	out := make([]mediaadmission.ShadowSample, 0, n)
	if n < s.Config.ShadowEvidenceCapacity {
		return append(out, s.telemetry.samples...)
	}
	out = append(out, s.telemetry.samples[s.telemetry.next:]...)
	return append(out, s.telemetry.samples[:s.telemetry.next]...)
}
func (s *Session) RecordSelection(owner mediaadmission.OwnerID, domain mediaadmission.DomainID, answered, active bool, at time.Time) {
	if s.telemetry != nil {
		s.telemetry.diagnostics.Selection(owner, domain, answered, active, at)
		if s.telemetry.correlator != nil {
			s.telemetry.correlator.Selection(owner, domain, s.telemetry.clock.at(at))
		}
	}
}

func (s *Session) RecordSelectionLifetime(owner mediaadmission.OwnerID, domain mediaadmission.DomainID, createdAt, selectedAt time.Time) {
	if s.telemetry != nil && s.telemetry.correlator != nil {
		// The lifetime hook can precede the compatibility selection hook.
		// Selection retains its first monotonic conversion without renewal.
		s.telemetry.correlator.Selection(owner, domain, s.telemetry.clock.at(selectedAt))
		s.telemetry.correlator.RecordLifetimeStart(owner, domain, s.telemetry.clock.at(createdAt))
	}
}

// RecordMediaExpectation is called after the owner's endpoint update. A
// confirmed scope snapshot supplies only a conservative publication upper
// bound; it never invents historical packet identity from current maps.
func (s *Session) RecordMediaExpectation(owner mediaadmission.OwnerID, domain mediaadmission.DomainID, known, active bool, revision uint64, at time.Time) {
	if s.telemetry == nil {
		return
	}
	s.telemetry.diagnostics.Expectation(owner, domain, known, active, revision, at)
	if s.telemetry.correlator == nil {
		return
	}
	var published, generation uint64
	if known && active && s.Controller != nil {
		for _, scope := range s.Controller.Status() {
			if scope.Domain == domain && scope.State == mediaadmission.StateShadow && !scope.ControlUncertain && scope.PendingUpdates == 0 && scope.InstalledGeneration == scope.DesiredGeneration {
				published, generation = s.telemetry.clock.now(), scope.LastConfirmed.Generation
			}
		}
	}
	s.telemetry.correlator.Expectation(owner, domain, known, active, revision, published, generation)
}

// ShadowFrameEligible binds pre-lock attribution checks to the immutable
// sampling interval installed for this capture session.
func (s *Session) ShadowFrameEligible(domain mediaadmission.DomainID, frame []byte) bool {
	return s.telemetry != nil && s.telemetry.correlator != nil && s.telemetry.correlator.FrameEligible(domain, frame)
}

// RecordObservedPacket runs once after managed capture activation and before
// decoding. Full bounded bytes remain transient; status exposes counts only.
func (s *Session) RecordObservedPacket(domain mediaadmission.DomainID, frame []byte) {
	if s.ShadowFrameEligible(domain, frame) {
		s.telemetry.correlator.Observed(domain, frame, s.telemetry.clock.now())
	}
}

// RecordMediaAttributionUnavailable belongs to unsampled missing-media
// accounting. It cannot imply loss of sampled full-frame correlation evidence.
func (s *Session) RecordMediaAttributionUnavailable() {
	if s.telemetry != nil {
		s.telemetry.diagnostics.AttributionUnavailable()
	}
}

// RecordAttributedPacket requires the adapter to verify current exact endpoint
// attribution to this selected owner lifetime before calling it.
func (s *Session) RecordAttributedPacket(owner mediaadmission.OwnerID, domain mediaadmission.DomainID, frame []byte) {
	if s.ShadowFrameEligible(domain, frame) {
		s.telemetry.correlator.Attributed(owner, domain, frame, s.telemetry.clock.now())
	}
}

// RecordAttributionUnavailable is a nonblocking diagnostic fallback when the
// adapter cannot verify an owner without waiting for lifecycle reconciliation.
func (s *Session) RecordAttributionUnavailable() {
	if s.telemetry == nil {
		return
	}
	s.telemetry.diagnostics.AttributionUnavailable()
	if s.telemetry.correlator != nil {
		s.telemetry.correlator.EvidenceLost(s.telemetry.clock.now())
	}
}
func (s *Session) RecordAttributedMedia(owner mediaadmission.OwnerID) {
	if s.telemetry != nil {
		s.telemetry.diagnostics.Attributed(owner)
	}
}
func (s *Session) RecordFinalized(owner mediaadmission.OwnerID) {
	if s.telemetry != nil {
		s.telemetry.diagnostics.Finalized(owner)
		if s.telemetry.correlator != nil {
			s.telemetry.correlator.Finalized(owner, s.telemetry.clock.now())
		}
	}
}

func (s *Session) maintainTelemetry() {
	if s.telemetry == nil {
		return
	}
	if s.telemetry.correlator != nil {
		s.maintainKernelEvidence()
	}
	for _, alert := range s.telemetry.diagnostics.MissingAlerts(time.Now()) {
		logger.Warn("Selected media has not been observed", "owner_reference", alert.Reference, "domain", alert.Domain, "state", "known-active-media-missing")
	}
}

func (s *Session) maintainKernelEvidence() {
	t := s.telemetry
	t.maintenanceMu.Lock()
	defer t.maintenanceMu.Unlock()
	if t.kernelLoss == nil {
		t.kernelLoss = make(map[mediaadmission.DomainID]kernelLossBaseline)
	}
	var passEpoch string
	var passCells int
	for _, domain := range s.Config.Domains() {
		baseline := t.kernelLoss[domain]
		var snapshot mediaadmission.KernelCounterSnapshot
		valid := false
		if t.counters != nil {
			var err error
			snapshot, err = t.counters(domain)
			valid = err == nil && validKernelCounters(snapshot)
		}
		if !valid || baseline.epoch == snapshot.CounterEpoch && baseline.epoch != "" && len(baseline.cells) != len(snapshot.EvidenceLost) {
			baseline.gap = true
			t.kernelLoss[domain] = baseline
			t.correlator.EvidenceLost(t.clock.now())
			continue
		}
		lost := baseline.gap || baseline.epoch != "" && baseline.epoch != snapshot.CounterEpoch
		if passEpoch == "" {
			passEpoch, passCells = snapshot.CounterEpoch, len(snapshot.EvidenceLost)
		} else if passEpoch != snapshot.CounterEpoch || passCells != len(snapshot.EvidenceLost) {
			lost = true
		}
		for i, cell := range snapshot.EvidenceLost {
			if cell.Overflow != 0 || baseline.epoch == "" && cell.Value != 0 {
				lost = true
			}
			if baseline.epoch == snapshot.CounterEpoch && baseline.cells[i] != cell {
				lost = true
			}
		}
		if lost {
			t.correlator.EvidenceLost(t.clock.now())
		}
		// A new backend epoch supplies a new fixed layout. Within an epoch,
		// reuse the original bounded backing rather than grow after a bad read.
		if baseline.epoch != snapshot.CounterEpoch {
			baseline.cells = make([]mediaadmission.KernelCounterCell, len(snapshot.EvidenceLost))
		}
		copy(baseline.cells, snapshot.EvidenceLost)
		baseline.epoch, baseline.gap = snapshot.CounterEpoch, false
		t.kernelLoss[domain] = baseline
	}
	// All domain changes and unavailable intervals fence pending claims before
	// settlement. No telemetry.mu is held during correlator callbacks.
	t.correlator.Advance(t.clock.now())
}
func (s *Session) closeTelemetry() error {
	if s.telemetry == nil || s.telemetry.stop == nil {
		return nil
	}
	err := s.telemetry.stop()
	<-s.telemetry.done
	return err
}
func (s *Session) logTransitions() {
	if s.telemetry == nil || s.Controller == nil {
		return
	}
	s.telemetry.mu.Lock()
	defer s.telemetry.mu.Unlock()
	for _, scope := range s.Controller.Status() {
		previous := s.telemetry.last[scope.Domain]
		if previous == scope.State {
			continue
		}
		s.telemetry.last[scope.Domain] = scope.State
		logger.Info("RTP admission state changed", "domain", scope.Domain, "previous", previous, "state", scope.State, "control_uncertain", scope.ControlUncertain, "pending_updates", scope.PendingUpdates, "desired_generation", scope.DesiredGeneration, "installed_generation", scope.InstalledGeneration)
	}
}
