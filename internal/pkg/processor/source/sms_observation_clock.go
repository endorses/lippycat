package source

import (
	"context"
	"errors"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// A finite replay clock advances only behind prior parsing, sink work and
// injection ingestion. Reading future records must not age accepted callbacks.
func (s *LocalSource) advanceSMSReplayObservation(info capture.PacketInfo) error {
	if !s.IsFiniteReplay() || !info.ObservationTimeKnown {
		return nil
	}
	s.smsMu.Lock()
	controller, clock := s.smsFlow, s.smsObservationClock
	s.smsMu.Unlock()
	if controller == nil && s.config.ProtocolMode != "voip" {
		return nil
	}
	s.mu.Lock()
	assembler, ctx := s.tcpAssembler, s.ctx
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	if assembler != nil {
		var err error
		switch drainer := assembler.(type) {
		case interface {
			DrainReplayObservation(context.Context, time.Time) error
		}:
			err = drainer.DrainReplayObservation(ctx, info.ObservationTime)
		case interface{ DrainCapture(context.Context) error }:
			err = drainer.DrainCapture(ctx)
		default:
			return errors.New("finite SMS reassembly requires ordered observation drain")
		}
		if err != nil {
			return err
		}
	}
	clock.Advance(info.ObservationTime)
	s.advanceVoIPObservation(info.ObservationTime)
	// Earlier parsing may have lazily created the default controller.
	s.expireSMSCurrent()
	return nil
}

func (s *LocalSource) smsRetentionTime(envelope *pipeline.PacketEnvelope) time.Time {
	s.smsMu.Lock()
	clock := s.smsObservationClock
	s.smsMu.Unlock()
	if clock.Replay() && envelope.Source.ObservationTimeKnown {
		return envelope.Source.ObservationTime
	}
	return clock.Now()
}

func (s *LocalSource) expireSMSCurrent() {
	s.smsMu.Lock()
	controller := s.smsFlow
	s.smsMu.Unlock()
	if controller != nil {
		controller.ExpireCurrent()
	}
}

// The native finisher and injection receiver have joined before this final
// high-water is applied. No earlier accepted message can still be dispatched.
func (s *LocalSource) finishSMSObservation() {
	s.mu.Lock()
	at, known := s.finalObservation, s.finalObservationKnown
	s.mu.Unlock()
	if !known {
		return
	}
	s.smsMu.Lock()
	controller, clock := s.smsFlow, s.smsObservationClock
	s.smsMu.Unlock()
	if controller != nil || s.config.ProtocolMode == "voip" {
		clock.Advance(at)
		s.advanceVoIPObservation(at)
		if controller != nil {
			controller.ExpireCurrent()
		}
	}
}

func (s *LocalSource) advanceVoIPObservation(at time.Time) {
	s.mu.Lock()
	processor := s.voipProcessor
	s.mu.Unlock()
	if processor != nil {
		processor.AdvanceObservation(at)
	}
}
