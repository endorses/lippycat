//go:build cli || hunter || tap || all

package voip

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// replaySIPStreamFactory drains parsers after ReassemblyEngine.Close has
// flushed and closed every input channel. Cancelling the factory immediately
// at EOF would discard queued SIP messages before the next replay pass.
// The assembler prevents further worker registration before calling Shutdown.
// Background maintenance workers are stopped by the regular factory shutdown.
type replaySIPStreamFactory struct {
	*sipStreamFactory
	ctx context.Context
}

func (f *replaySIPStreamFactory) Shutdown() error {
	done := make(chan struct{})
	go func() {
		f.streamWorkers.Wait()
		close(done)
	}()
	select {
	case <-done:
		return f.sipStreamFactory.Shutdown()
	case <-f.ctx.Done():
		return errors.Join(f.ctx.Err(), f.sipStreamFactory.Shutdown())
	}
}

// NewReplaySipStreamFactoryWithConfig preserves accepted parser work until
// native EOF. The assembler owner must stop ingress and close every stream
// before Shutdown; callers must keep message consumers alive until it returns.
func NewReplaySipStreamFactoryWithConfig(ctx context.Context, handler SIPMessageHandler, cfg Config, callActive func(string) bool) SIPStreamFactory {
	factory := NewSipStreamFactoryWithConfig(ctx, handler, cfg, callActive).(*sipStreamFactory)
	return &replaySIPStreamFactory{sipStreamFactory: factory, ctx: ctx}
}

// NewReplaySipStreamFactoryWithScopedCallActive uses immutable input scope for
// call-aware stream retention while preserving one shared stream capacity.
func NewReplaySipStreamFactoryWithScopedCallActive(ctx context.Context, handler SIPMessageHandler, cfg Config, active func(string, observationscope.Scope) bool) SIPStreamFactory {
	factory := NewSipStreamFactoryWithConfig(ctx, handler, cfg, nil).(*sipStreamFactory)
	factory.callActiveScoped = active
	return &replaySIPStreamFactory{sipStreamFactory: factory, ctx: ctx}
}

// NewReplaySipStreamFactoryWithSourceCallActive retains immutable checked source
// context for call-aware timeouts, sharing the same stream admission budget.
func NewReplaySipStreamFactoryWithSourceCallActive(ctx context.Context, handler SIPMessageHandler, cfg Config, active func(string, pipeline.SourceProvenance) bool) SIPStreamFactory {
	factory := NewSipStreamFactoryWithConfig(ctx, handler, cfg, nil).(*sipStreamFactory)
	factory.callActiveSource = active
	return &replaySIPStreamFactory{sipStreamFactory: factory, ctx: ctx}
}
