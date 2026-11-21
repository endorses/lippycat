//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

type protocolPassTestProcessor struct {
	finished bool
	filter   voip.ApplicationFilter
}

func (*protocolPassTestProcessor) ProcessPacket(capture.PacketInfo) bool { return true }
func (p *protocolPassTestProcessor) FinishCapture(context.Context) error {
	p.finished = true
	return nil
}

func TestCaptureProtocolPassRearmsOnlyNativeOwnerOnSameHunter(t *testing.T) {
	h := &Hunter{ctx: t.Context(), applicationFilter: &ApplicationFilter{}}
	var processors []*protocolPassTestProcessor
	starts, closes := 0, 0
	factory := func(_ context.Context, got *Hunter) (CaptureProtocolPass, error) {
		require.Same(t, h, got)
		if len(processors) > 0 {
			require.Equal(t, len(processors), closes, "old native owner must close before new construction")
		}
		p := &protocolPassTestProcessor{}
		processors = append(processors, p)
		return CaptureProtocolPass{Processor: p, Start: func() {
			require.Same(t, h.applicationFilter, p.filter, "unchanged matcher is installed before worker start")
			starts++
		}, Close: func() error { require.True(t, p.finished, "caller joins EOF before rearm"); closes++; return nil }}, nil
	}
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), factory))
	require.True(t, h.hasCaptureProtocolPassFactory())
	require.Same(t, processors[0], h.packetProcessor)
	require.Equal(t, 1, starts)
	require.NoError(t, processors[0].FinishCapture(t.Context()))
	require.NoError(t, h.rearmCaptureProtocolPass(t.Context()))
	require.Len(t, processors, 2)
	require.NotSame(t, processors[0], processors[1])
	require.Same(t, processors[1], h.packetProcessor)
	require.Equal(t, 2, starts)
	require.NoError(t, processors[1].FinishCapture(t.Context()))
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.Equal(t, 2, closes)
	require.False(t, h.hasCaptureProtocolPassFactory())
	require.ErrorContains(t, h.rearmCaptureProtocolPass(t.Context()), "closed")
}

func TestCaptureProtocolPassConstructionFailureDoesNotStartOrPublishOwner(t *testing.T) {
	h := &Hunter{ctx: t.Context()}
	failure := errors.New("native setup failed")
	closed, started := 0, 0
	err := h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Start: func() { started++ }, Close: func() error { closed++; return nil }}, failure
	})
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, closed)
	require.Zero(t, started)
	require.Nil(t, h.packetProcessor)
	require.False(t, h.hasCaptureProtocolPassFactory())
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, h.ConfigureCaptureProtocolPass(canceled, func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		t.Fatal("canceled setup invoked factory")
		return CaptureProtocolPass{}, nil
	}), context.Canceled)
}

func TestCaptureProtocolPassCleanupFailureRemainsRetryableWithoutNewPublication(t *testing.T) {
	h := &Hunter{ctx: t.Context()}
	failure := errors.New("native cleanup failed")
	calls, closes := 0, 0
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		calls++
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Close: func() error {
			closes++
			if closes == 1 {
				return failure
			}
			return nil
		}}, nil
	}))
	require.ErrorIs(t, h.rearmCaptureProtocolPass(t.Context()), failure)
	require.Equal(t, 1, calls)
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.Equal(t, 2, closes)
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.Equal(t, 2, closes)
}

func (p *protocolPassTestProcessor) SetApplicationFilter(filter voip.ApplicationFilter) {
	p.filter = filter
}

func TestRearmedCaptureProtocolLifetimeOutlivesBoundedSetup(t *testing.T) {
	run, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	h := &Hunter{ctx: run}
	var contexts []context.Context
	factory := func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		contexts = append(contexts, ctx)
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}}, nil
	}
	require.NoError(t, h.ConfigureCaptureProtocolPass(run, factory))
	setup, cancelSetup := context.WithTimeout(run, time.Second)
	require.NoError(t, h.rearmCaptureProtocolPass(setup))
	require.Len(t, contexts, 2)
	require.ErrorIs(t, contexts[0].Err(), context.Canceled, "retirement cancels only the prior pass")
	cancelSetup()
	require.NoError(t, contexts[1].Err(), "successful bounded setup must not own native parser lifetime")
	require.NoError(t, run.Err())
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.ErrorIs(t, contexts[1].Err(), context.Canceled)
	require.NoError(t, run.Err(), "native cleanup does not cancel the run")
}

func TestCanceledCaptureProtocolRearmJoinsUnpublishedNativeOwner(t *testing.T) {
	h := &Hunter{ctx: t.Context()}
	entered, joined := make(chan struct{}), make(chan struct{})
	calls, started := 0, 0
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		calls++
		if calls == 1 {
			return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}}, nil
		}
		close(entered)
		<-ctx.Done()
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Start: func() { started++ }, Close: func() error { require.ErrorIs(t, ctx.Err(), context.Canceled); close(joined); return nil }}, ctx.Err()
	}))
	setup, cancel := context.WithCancel(t.Context())
	setup, deadlineCancel := context.WithTimeout(setup, time.Second)
	defer deadlineCancel()
	done := make(chan error, 1)
	go func() { done <- h.rearmCaptureProtocolPass(setup) }()
	<-entered
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	select {
	case <-joined:
	default:
		t.Fatal("failed setup returned before native owner joined")
	}
	require.Zero(t, started)
	require.NoError(t, h.ctx.Err())
	require.NoError(t, h.CloseCaptureProtocolPass())
}

func TestInitialCaptureProtocolLifetimeSurvivesConfigureStopRequest(t *testing.T) {
	h := &Hunter{ctx: t.Context()}
	initial, cancel := context.WithCancel(t.Context())
	var native context.Context
	require.NoError(t, h.ConfigureCaptureProtocolPass(initial, func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		native = ctx
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}}, nil
	}))
	cancel()
	require.NoError(t, native.Err(), "accepted owner survives the request signal")
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.ErrorIs(t, native.Err(), context.Canceled)
}
