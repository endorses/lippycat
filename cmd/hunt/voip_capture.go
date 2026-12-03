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
	finitePublication     bool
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
	factory := voip.NewReplaySipStreamFactoryWithSourceCallActive(ctx, tcp, config, func(rawID string, source pipeline.SourceProvenance) bool {
		key, err := tcp.CallCorrelationKey(source)
		return err == nil && tracker.IsCallActiveScoped(rawID, key)
	})
	clock := tracker.ObservationClock()
	reassembly := pipeline.DefaultReassemblyConfig()
	if !clock.Replay() {
		reassembly.Clock = pipeline.WithObservationNow(reassembly.Clock, clock.Now)
	}
	assembler := pipeline.NewReassemblyEngine(factory, reassembly)
	processor := voip.NewVoIPPacketProcessorWithContext(ctx, tracker, forwarder, buffer)
	processor.SetTCPHandler(tcp)
	if originalProducer, ok := forwarder.(interface{ PreserveTCPOriginals() bool }); ok {
		processor.SetPreserveTCPOriginals(originalProducer.PreserveTCPOriginals())
	}
	if originalProducer, ok := forwarder.(interface{ PreserveFragmentedTCPOriginals() bool }); ok {
		processor.SetPreserveFragmentedTCPOriginals(originalProducer.PreserveFragmentedTCPOriginals())
	}
	if eventProducer, ok := forwarder.(interface{ RetainFiniteVoIPEventTCPOriginals() bool }); ok && eventProducer.RetainFiniteVoIPEventTCPOriginals() {
		processor.SetPreserveTCPOriginals(true)
		processor.SetPreserveFragmentedTCPOriginals(true)
	}
	if originalProducer, ok := forwarder.(interface{ PreserveLiveTCPOriginals() bool }); ok {
		processor.SetPreserveLiveTCPOriginals(originalProducer.PreserveLiveTCPOriginals())
	}
	if eventProducer, ok := forwarder.(interface{ RetainLiveVoIPEventTCPOriginals() bool }); ok && eventProducer.RetainLiveVoIPEventTCPOriginals() {
		processor.SetPreserveLiveTCPOriginals(true)
		processor.SetPreserveFragmentedTCPOriginals(true)
	}
	if err := processor.SetSIPRetention(config.SIPRetention); err != nil {
		panic(err)
	}
	if err := processor.SetSIPRetentionErrorHandler(config.OnSIPRetentionError); err != nil {
		panic(err)
	}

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

// DrainTCP joins live parser callbacks after capture input has quiesced.
func (o *hunterVoIPCaptureOwner) DrainTCP(ctx context.Context) error {
	return o.assembler.DrainCapture(ctx)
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
		if o.finitePublication {
			// Close publishes any final TCP callbacks. Their SIP and multipart
			// owners must settle before the final observation expires them.
			o.finishErr = o.JoinFiniteTCPPublication(o.ctx, o.assembler.Close)
			o.drainFiniteOutput(o.ctx)
		} else {
			o.finishErr = o.assembler.Close()
		}
		o.feedMu.Lock()
		if o.finalObservationKnown && o.observationErr == nil {
			if !o.finitePublication {
				o.observationErr = o.VoIPPacketProcessor.DrainSIP(o.ctx)
			}
			if o.observationErr == nil {
				o.commitObservationLocked(o.finalObservation)
			}
		}
		complete := o.finishErr == nil && o.observationErr == nil && ctx.Err() == nil && o.ctx.Err() == nil
		o.feedMu.Unlock()
		if complete {
			o.VoIPPacketProcessor.CloseAfterCapture(o.ctx)
		} else {
			o.VoIPPacketProcessor.Close()
		}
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
	if err := o.assembler.DrainReplayObservation(o.ctx, at); err != nil {
		return err
	}
	if err := o.VoIPPacketProcessor.DrainSIP(o.ctx); err != nil {
		return err
	}
	o.commitObservationLocked(at)
	return nil
}

func (o *hunterVoIPCaptureOwner) commitObservationLocked(at time.Time) {
	o.observationHigh = o.observationClock.Advance(at)
	o.observationKnown = true
	o.tracker.AdvanceObservation(o.observationHigh)
	o.buffer.AdvanceObservation(o.observationHigh)
	o.ExpireSIPAnalysisCurrent()
	o.ExpireSMSCurrent()
}

func (o *hunterVoIPCaptureOwner) SetFinitePublication(enabled bool) {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	o.SetFiniteSIPPublication(enabled)
	o.SetFiniteRTPPublication(enabled)
	o.finitePublication = enabled
}

func (o *hunterVoIPCaptureOwner) PrepareFiniteReplayObservation(ctx context.Context, at time.Time) error {
	o.feedMu.Lock()
	err := o.observationErr
	advances := !o.observationKnown || at.After(o.observationHigh)
	o.feedMu.Unlock()
	if err != nil || !advances {
		return err
	}
	err = o.JoinFiniteTCPPublication(ctx, func() error { return o.assembler.DrainReplayObservation(ctx, at) })
	o.recordFiniteError(err)
	o.drainFiniteOutput(ctx)
	return o.FinitePublicationError()
}

func (o *hunterVoIPCaptureOwner) CommitFiniteReplayObservation(at time.Time) error {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	if o.observationErr == nil && (!o.observationKnown || at.After(o.observationHigh)) {
		o.commitObservationLocked(at)
	}
	return o.observationErr
}

func (o *hunterVoIPCaptureOwner) DrainFinitePublication(ctx context.Context) {
	// Join callbacks for this input even when consecutive records have the
	// same timestamp. Their output precedes the next packet's selection.
	err := o.JoinFiniteTCPPublication(ctx, func() error { return o.assembler.DrainCapture(ctx) })
	o.recordFiniteError(err)
	o.drainFiniteOutput(ctx)
}

func (o *hunterVoIPCaptureOwner) drainFiniteOutput(ctx context.Context) {
	o.recordFiniteError(o.DrainFiniteSIPPublication(ctx))
	o.recordFiniteError(o.DrainFiniteRTPPublication(ctx))
}

func (o *hunterVoIPCaptureOwner) recordFiniteError(err error) {
	if err != nil {
		o.feedMu.Lock()
		if o.observationErr == nil {
			o.observationErr = err
		}
		o.feedMu.Unlock()
	}
}

func (o *hunterVoIPCaptureOwner) FinitePublicationError() error {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	return o.observationErr
}
func (o *hunterVoIPCaptureOwner) ProcessPacket(info capture.PacketInfo) bool {
	o.feedMu.Lock()
	defer o.feedMu.Unlock()
	if o.observationClock.Replay() && !o.finitePublication {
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
