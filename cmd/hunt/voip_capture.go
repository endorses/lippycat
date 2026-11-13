//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// hunterVoIPCaptureOwner keeps native EOF and the asynchronous forwarding sinks
// on the producer side of the hunter's final seal. Callers stop packet ingress
// before FinishCapture and retain their forwarding producer until it returns.
type hunterVoIPCaptureOwner struct {
	*voip.VoIPPacketProcessor
	tracker               *voip.CallTracker
	buffer                *voip.BufferManager
	feedMu                sync.Mutex
	observationClock      *observationclock.Clock
	observationKnown      bool
	observationErr        error
	observationHigh       time.Time
	finalObservation      time.Time
	finalObservationKnown bool
	tcp                   *voip.HunterForwardHandler
	assembler             *pipeline.ReassemblyEngine
	ctx                   context.Context
	cancel                context.CancelFunc
	mu                    sync.Mutex
	started, finishing    bool
	workers               sync.WaitGroup
	finishOnce            sync.Once
	finishErr             error
}

func newHunterVoIPCaptureOwner(parent context.Context, tracker *voip.CallTracker, forwarder voip.PacketForwarder, buffer *voip.BufferManager, config voip.Config) *hunterVoIPCaptureOwner {
	config = voip.WithSIPRetention(config)
	ctx, cancel := context.WithCancel(parent)
	tcp := voip.NewHunterForwardHandlerWithContext(ctx, tracker, forwarder, buffer)
	factory := voip.NewReplaySipStreamFactoryWithScopedCallActive(ctx, tcp, config, func(rawID string, scope observationscope.Scope) bool {
		if scope.InputFile() == "" {
			return tracker.IsCallActive(rawID)
		}
		key, err := observationscope.FileCorrelationKey(scope)
		return err == nil && tracker.IsCallActiveScoped(rawID, key)
	})
	assembler := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	processor := voip.NewVoIPPacketProcessorWithContext(ctx, tracker, forwarder, buffer)
	processor.SetTCPHandler(tcp)
	if err := processor.SetSIPRetention(config.SIPRetention); err != nil {
		panic(err)
	}
	if err := processor.SetSIPRetentionErrorHandler(config.OnSIPRetentionError); err != nil {
		panic(err)
	}

	clock := tracker.ObservationClock()
	if err := processor.SetSMSObservationClock(clock); err != nil {
		panic(err)
	}
	processor.SetAssembler(assembler)
	return &hunterVoIPCaptureOwner{tracker: tracker, buffer: buffer, observationClock: clock, VoIPPacketProcessor: processor, tcp: tcp, assembler: assembler, ctx: ctx, cancel: cancel}
}

func (o *hunterVoIPCaptureOwner) start() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.started || o.finishing {
		return
	}
	o.started = true
	o.workers.Add(2)
	go func() { defer o.workers.Done(); o.RunSMS(o.ctx) }()
	go func() {
		defer o.workers.Done()
		if err := o.assembler.Run(o.ctx); err != nil {
			logger.Error("Hunter SIP reassembly stopped", "error", err)
		}
	}()
}

// FinishCapture joins accepted native parser and forwarding work. EOF drains
// before cancellation; a caller abort propagates immediately but still joins.
func (o *hunterVoIPCaptureOwner) FinishCapture(ctx context.Context) error {
	stop := context.AfterFunc(ctx, o.cancel)
	defer stop()
	o.finishOnce.Do(func() {
		o.mu.Lock()
		o.finishing = true
		o.mu.Unlock()
		o.finishErr = o.assembler.Close()
		o.feedMu.Lock()
		if o.finalObservationKnown && o.observationErr == nil {
			if err := o.VoIPPacketProcessor.DrainSIP(o.ctx); err != nil {
				o.observationErr = err
			} else {
				o.observationHigh = o.observationClock.Advance(o.finalObservation)
				o.observationKnown = true
				o.tracker.AdvanceObservation(o.observationClock.Now())
				o.buffer.AdvanceObservation(o.observationClock.Now())
				o.ExpireSIPAnalysisCurrent()
				o.ExpireSMSCurrent()
			}
		}
		o.feedMu.Unlock()
		o.VoIPPacketProcessor.Close()
		o.cancel()
		o.workers.Wait()
	})
	o.feedMu.Lock()
	observationErr := o.observationErr
	o.feedMu.Unlock()
	return errors.Join(o.finishErr, observationErr, ctx.Err())
}

// Close is the abort fallback for setup failures and ordinary live shutdown.
func (o *hunterVoIPCaptureOwner) Close() error {
	o.cancel()
	err := o.FinishCapture(context.Background())
	if hunterVoIPCancellationOnly(err) {
		return nil
	}
	return err
}

func hunterVoIPCancellationOnly(err error) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !hunterVoIPCancellationOnly(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return hunterVoIPCancellationOnly(wrapped.Unwrap())
	default:
		return err == context.Canceled || err == context.DeadlineExceeded
	}
}

// AdvanceReplayObservation is called only by the ordered raw owner, including
// its final excluded tail. Queued earlier SIP callbacks complete before time moves.
func (o *hunterVoIPCaptureOwner) AdvanceReplayObservation(at time.Time) error {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	err := o.advanceReplayObservationLocked(at)
	if err != nil && o.observationClock.Replay() {
		o.observationErr = err
		o.cancel()
	}
	return err
}
func (o *hunterVoIPCaptureOwner) advanceReplayObservationLocked(at time.Time) error {
	if !o.observationClock.Replay() {
		return errors.New("live SIP owner cannot accept replay progress")
	}
	if o.observationErr != nil {
		return o.observationErr
	}
	if o.observationKnown && !at.After(o.observationHigh) {
		return nil
	}
	if err := o.assembler.DrainCapture(o.ctx); err != nil {
		return err
	}
	if err := o.VoIPPacketProcessor.DrainSIP(o.ctx); err != nil {
		return err
	}
	o.observationHigh = o.observationClock.Advance(at)
	o.observationKnown = true
	o.tracker.AdvanceObservation(o.observationClock.Now())
	o.buffer.AdvanceObservation(o.observationClock.Now())
	o.ExpireSIPAnalysisCurrent()
	o.ExpireSMSCurrent()
	return nil
}
func (o *hunterVoIPCaptureOwner) ProcessPacket(info capture.PacketInfo) bool {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	if o.observationClock.Replay() {
		at := info.ObservationTime
		if !info.ObservationTimeKnown && info.Packet != nil {
			at = info.Packet.Metadata().Timestamp
		}
		if err := o.advanceReplayObservationLocked(at); err != nil {
			o.observationErr = err
			o.cancel()
			logger.Error("Advance ordered hunter SIP observation", "error", err)
			return false
		}
	}
	return o.VoIPPacketProcessor.ProcessPacket(info)
}

// RecordFinalReplayObservation records an excluded final tail without aging SMS
// that native EOF may still recover from queued pages beyond a transport gap.
func (o *hunterVoIPCaptureOwner) RecordFinalReplayObservation(at time.Time) error {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	if !o.observationClock.Replay() {
		return errors.New("live SIP owner cannot accept final replay progress")
	}
	if !o.finalObservationKnown || at.After(o.finalObservation) {
		o.finalObservation, o.finalObservationKnown = at, true
	}
	return o.observationErr
}
