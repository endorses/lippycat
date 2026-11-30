package source

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
)

// ReplayPassBoundary joins an accepted pass's processing and output custody.
// Consumers intercept this local control record without counting or projecting
// it as packets, and Complete only after all preceding work has settled.
type ReplayPassBoundary struct {
	Pass                  uint32
	Final                 bool
	FinalObservation      time.Time
	FinalObservationKnown bool
	result                chan error
	once                  sync.Once
}

// Complete is cancellation-safe and idempotent; abandoned markers must not be
// completed as successful processing. The producer may already have canceled.
func (b *ReplayPassBoundary) Complete(err error) {
	if b != nil && b.result != nil {
		b.once.Do(func() { b.result <- err })
	}
}

// EnableReplayPassBoundaries opts a local consumer into ordered pass markers.
// It must be called before Start. Legacy single-pass embedders can continue
// finalizing on Batches closure without implementing this handshake.
func (s *LocalSource) EnableReplayPassBoundaries() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped {
		return errors.New("replay pass boundaries must be enabled before source start")
	}
	s.replayPassBoundaries = true
	return nil
}

// SetReplayPassRearm installs the composition-owned reset for passes 2 onward.
// It runs after native producers and downstream custody join, with capture
// policy pinned and no source mutex held. It must preserve run authorization,
// reset app-filter/DNS state and replace terminal native parser owners using
// the normal source setters. Failure is terminal before the next input opens.
func (s *LocalSource) SetReplayPassRearm(rearm func(context.Context, uint32) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped || rearm == nil || s.replayPassRearm != nil {
		return errors.New("replay pass rearm must be configured once before source start")
	}
	s.replayPassRearm = rearm
	return nil
}

// HasRepeatedOfflinePasses reports whether this source will reopen its input
// list. The configured count is immutable after construction.
func (s *LocalSource) HasRepeatedOfflinePasses() bool {
	return len(s.config.OfflineFiles) != 0 && s.offlinePassCount() > 1
}

func (s *LocalSource) offlinePassCount() uint32 {
	if s.config.OfflinePasses != nil {
		return *s.config.OfflinePasses
	}
	return 1
}

func (s *LocalSource) offlineFailure() error {
	s.offlineErrorMu.Lock()
	defer s.offlineErrorMu.Unlock()
	return s.offlineError
}

func (s *LocalSource) runOfflinePasses() error {
	for pass := uint32(1); ; pass++ {
		// EOF/fault ends the reader, not its accepted prefix. Native EOF and
		// injection producers finish inside batchingOfflineLoop before it joins.
		select {
		case <-s.captureDone:
		case <-s.ctx.Done():
			s.captureCancel()
			<-s.captureDone
		}
		<-s.batchingDone
		if err := s.ctx.Err(); err != nil {
			return err
		}
		final := pass == s.offlinePassCount() || s.offlineFailure() != nil
		if s.replayPassBoundaries {
			at, known := s.FinalObservation()
			boundary := &ReplayPassBoundary{Pass: pass, Final: final, FinalObservation: at, FinalObservationKnown: known, result: make(chan error, 1)}
			select {
			case s.batches <- &PacketBatch{ReplayPassBoundary: boundary, ReplayPass: s.CurrentReplayPass(), SourceID: s.SourceID(), CaptureEpoch: s.CurrentCaptureEpoch(), HistoricalReplay: true}:
			case <-s.ctx.Done():
				return s.ctx.Err()
			}
			select {
			case err := <-boundary.result:
				if err != nil {
					return fmt.Errorf("settle offline pass %d: %w", pass, err)
				}
			case <-s.ctx.Done():
				return s.ctx.Err()
			}
		}
		if final {
			return s.ctx.Err()
		}
		if err := s.rearmOfflinePass(pass + 1); err != nil {
			return err
		}
	}
}

func (s *LocalSource) rearmOfflinePass(next uint32) error {
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.callFilterCache.Clear()
	s.closeSMS()
	// No retired reader, parser or selected callback remains at this explicit
	// boundary. The next pass may legitimately replay older physical times;
	// the live policy-replacement timestamp fence must not reject them.
	s.smsBoundaryTime.Store(0)
	if err := s.radiusProcessor.ResetDomain(clockdomain.Replay); err != nil {
		return fmt.Errorf("reset replay RADIUS: %w", err)
	}
	if err := s.ObservationClock().ResetReplay(); err != nil {
		return err
	}
	if err := s.ProtocolObservationClock().ResetReplay(); err != nil {
		return err
	}
	s.recordFinalObservation(time.Time{}, false)
	if err := s.replayPassRearm(s.ctx, next); err != nil {
		return fmt.Errorf("rearm offline pass %d: %w", next, err)
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.validateOfflineConfig(); err != nil {
		return err
	}
	buffer, err := s.newPacketBuffer()
	if err != nil {
		return err
	}
	old := s.packetBuffer.Load()
	s.captureCancel()
	old.Close()
	s.replacePacketBuffer(old, buffer)
	// The old pass is fully joined. Publish only the pending ordinal here;
	// successful activation commits it before any new record can be processed.
	s.pendingReplayPass.Store(next)
	s.mu.Lock()
	err = s.startCaptureLocked(s.config.BPFFilter, s.capturePredicate)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.batchingDone = make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer close(s.batchingDone)
		s.batchingLoopWithWorkers(s.detectionWorkers)
	}()
	return nil
}

// CurrentCaptureEpoch identifies the active native replay pass. It is published
// before the first input record and remains stable through native EOF and
// downstream settlement. Live sources retain the empty legacy epoch.
func (s *LocalSource) CurrentCaptureEpoch() string {
	if epoch := s.captureEpoch.Load(); epoch != nil {
		return *epoch
	}
	return ""
}

// CurrentReplayPass is stable through native EOF and downstream settlement.
// Offline sources begin at one; live sources remain zero.
func (s *LocalSource) CurrentReplayPass() uint32 { return s.currentReplayPass.Load() }

// FirstCaptureEpoch is empty before successful activation and immutable after
// the first pass, including when a later activation or settlement fails.
func (s *LocalSource) FirstCaptureEpoch() string {
	if epoch := s.firstCaptureEpoch.Load(); epoch != nil {
		return *epoch
	}
	return ""
}
