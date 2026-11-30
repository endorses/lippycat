package source

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
)

// SetObservationClock configures one immutable capture owner before Start.
func (s *LocalSource) SetObservationClock(clock *observationclock.Clock) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if clock == nil || s.started || s.stopped || s.observationClockFixed {
		return errors.New("observation clock must be configured once before local capture or observation")
	}
	smsClock := clock
	if clock.Replay() {
		smsClock = observationclock.NewReplay()
	}
	s.smsMu.Lock()
	if s.smsFlow != nil {
		if err := s.smsFlow.SetObservationClock(smsClock); err != nil {
			s.smsMu.Unlock()
			return err
		}
	}
	s.smsObservationClock = smsClock
	s.smsMu.Unlock()
	s.observationClock.Store(clock)
	s.observationClockFixed = true
	s.callFilterCache.SetClock(clock)
	return nil
}
func (s *LocalSource) ObservationClock() *observationclock.Clock {
	return s.observationClock.Load()
}

// RADIUS samples this under its own mutex. Reading the source clock without
// taking s.mu also lets source rotation acquire the RADIUS mutex safely.
func (s *LocalSource) radiusLiveNow() time.Time {
	if clock := s.ObservationClock(); clock != nil && !clock.Replay() {
		return clock.Now()
	}
	return time.Now()
}
func (s *LocalSource) advancePacketObservation(info capture.PacketInfo) {
	// Live owners sample monotonic now; replay records carry their exact pass
	// high-water, so no packet inspection is needed before the demand gate.
	at := info.ObservationTime
	s.mu.Lock()
	s.observationClockFixed = true
	clock, filter, dns := s.ObservationClock(), s.appFilter, s.dnsProcessor
	s.mu.Unlock()
	domain := capture.ExpiryClockDomain(info)
	if s.IsFiniteReplay() {
		domain = clockdomain.Replay
	}
	s.radiusProcessor.AdvanceCaptureObservation(domain, at, info.ObservationTimeKnown)
	if clock != nil {
		clock.Advance(at)
		s.callFilterCache.Expire()
	}
	if owner, ok := filter.(interface{ AdvanceObservation(time.Time) }); ok {
		owner.AdvanceObservation(at)
	}
	if owner, ok := dns.(interface{ AdvanceObservation(time.Time) }); ok {
		owner.AdvanceObservation(at)
	}
}

func (s *LocalSource) recordFinalObservation(at time.Time, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finalObservation, s.finalObservationKnown = at, known
}
func (s *LocalSource) finishObservation() {
	s.mu.Lock()
	at, known := s.finalObservation, s.finalObservationKnown
	s.mu.Unlock()
	if known {
		s.advancePacketObservation(capture.PacketInfo{ObservationTime: at, ObservationTimeKnown: true})
	}
}

// IsFiniteReplay identifies the immutable capture mode selected at construction.
func (s *LocalSource) IsFiniteReplay() bool { return len(s.config.OfflineFiles) != 0 }

// FinalObservation reports the reader's final high-water. Consumers must wait
// for Batches to close and drain before applying it to their analysis owner:
// recording this value does not authorize aging queued older packets early.
func (s *LocalSource) FinalObservation() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finalObservation, s.finalObservationKnown
}

// ProtocolObservationClock is the ordered SIP/SMS retention clock. Replay
// consumers share this clock at construction and advance it only after drains.
func (s *LocalSource) ProtocolObservationClock() *observationclock.Clock {
	s.smsMu.Lock()
	defer s.smsMu.Unlock()
	return s.smsObservationClock
}
