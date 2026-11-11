//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

// hunterVoIPCaptureOwner keeps native EOF and the asynchronous forwarding sinks
// on the producer side of the hunter's final seal. Callers stop packet ingress
// before FinishCapture and retain their forwarding producer until it returns.
type hunterVoIPCaptureOwner struct {
	*voip.VoIPPacketProcessor
	tcp                *voip.HunterForwardHandler
	assembler          *pipeline.ReassemblyEngine
	ctx                context.Context
	cancel             context.CancelFunc
	mu                 sync.Mutex
	started, finishing bool
	workers            sync.WaitGroup
	finishOnce         sync.Once
	finishErr          error
}

func newHunterVoIPCaptureOwner(parent context.Context, tracker *voip.CallTracker, forwarder voip.PacketForwarder, buffer *voip.BufferManager, config voip.Config) *hunterVoIPCaptureOwner {
	config = voip.WithSIPRetention(config)
	ctx, cancel := context.WithCancel(parent)
	tcp := voip.NewHunterForwardHandlerWithContext(ctx, tracker, forwarder, buffer)
	factory := voip.NewReplaySipStreamFactoryWithConfig(ctx, tcp, config, tracker.IsCallActive)
	assembler := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	processor := voip.NewVoIPPacketProcessorWithContext(ctx, tracker, forwarder, buffer)
	processor.SetTCPHandler(tcp)
	if err := processor.SetSIPRetention(config.SIPRetention); err != nil {
		panic(err)
	}
	if err := processor.SetSIPRetentionErrorHandler(config.OnSIPRetentionError); err != nil {
		panic(err)
	}

	processor.SetAssembler(assembler)
	return &hunterVoIPCaptureOwner{VoIPPacketProcessor: processor, tcp: tcp, assembler: assembler, ctx: ctx, cancel: cancel}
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
		o.VoIPPacketProcessor.Close()
		o.cancel()
		o.workers.Wait()
	})
	return errors.Join(o.finishErr, ctx.Err())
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
