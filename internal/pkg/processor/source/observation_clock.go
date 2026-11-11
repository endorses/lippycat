package source

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
)

// SetObservationClock configures one immutable capture owner before Start.
func (s *LocalSource) SetObservationClock(clock *observationclock.Clock) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if clock == nil || s.started || s.stopped || s.observationClockConfigured {
		return errors.New("observation clock must be configured once before local capture starts")
	}
	s.observationClock = clock
	s.observationClockConfigured = true
	s.callFilterCache.SetClock(clock)
	return nil
}
func (s *LocalSource) ObservationClock() *observationclock.Clock {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observationClock
}
func (s *LocalSource) advancePacketObservation(info capture.PacketInfo) {
	// Live owners sample monotonic now; replay records carry their exact pass
	// high-water, so no packet inspection is needed before the demand gate.
	at := info.ObservationTime
	s.mu.Lock()
	clock, filter, dns := s.observationClock, s.appFilter, s.dnsProcessor
	s.mu.Unlock()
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
