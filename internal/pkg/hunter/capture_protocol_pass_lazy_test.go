//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
)

func lazyProtocolPassHunter(t *testing.T) (*Hunter, func()) {
	t.Helper()
	spool, _ := packetMaintenanceSpool(t, time.Now, 8)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	h := &Hunter{ctx: t.Context(), packetSpool: spool, applicationFilter: &ApplicationFilter{}}
	grant := func() {
		t.Helper()
		status := spool.Status()
		require.NoError(t, spool.EnableDestinationAfterAuthentication(status.Identity, status.DestinationAccess))
		require.True(t, h.packetDestinationProductionAllowed())
	}
	t.Cleanup(func() { require.NoError(t, h.CloseCaptureProtocolPass()) })
	return h, grant
}

func TestBlockedCaptureProtocolPassDefersConstructionUntilGrant(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	calls, starts, closes := 0, 0, 0
	p := &protocolPassTestProcessor{}
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(_ context.Context, got *Hunter) (CaptureProtocolPass, error) {
		require.Same(t, h, got)
		calls++
		return CaptureProtocolPass{Processor: p, Start: func() {
			require.Same(t, h.applicationFilter, p.filter, "filter installation precedes native workers")
			starts++
		}, Close: func() error { closes++; return nil }}, nil
	}))
	require.True(t, h.hasCaptureProtocolPassFactory())
	require.Zero(t, calls, "constructors may start workers even without a pass Start callback")
	require.Nil(t, h.packetProcessor)
	require.ErrorIs(t, h.activateCaptureProtocolPass(t.Context()), packetspool.ErrDestinationBlocked)
	require.ErrorIs(t, h.rearmCaptureProtocolPass(t.Context()), packetspool.ErrDestinationBlocked)
	require.Zero(t, calls)
	grant()
	require.NoError(t, h.activateCaptureProtocolPass(t.Context()))
	require.Same(t, p, h.packetProcessor)
	require.Equal(t, 1, calls)
	require.Equal(t, 1, starts)
	// Reconnect/setup owners can race to ensure activation, but cannot recreate
	// a native generation that may already retain a partial message.
	var workers sync.WaitGroup
	errors := make(chan error, 8)
	for range 8 {
		workers.Go(func() { errors <- h.activateCaptureProtocolPass(t.Context()) })
	}
	workers.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
	require.Equal(t, 1, calls)
	require.Equal(t, 1, starts)
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.Equal(t, 1, closes)
}

func TestBlockedCaptureProtocolPassCloseWithoutActivation(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		t.Fatal("closed deferred pass must never construct a native owner")
		return CaptureProtocolPass{}, nil
	}))
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.NoError(t, h.CloseCaptureProtocolPass())
	grant()
	require.ErrorContains(t, h.activateCaptureProtocolPass(t.Context()), "closed")
	require.ErrorContains(t, h.rearmCaptureProtocolPass(t.Context()), "closed")
	require.Nil(t, h.packetProcessor)
}

func TestDeferredCaptureProtocolPassSetupDoesNotOwnSuccessfulLifetime(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	run, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	h.ctx = run
	var native context.Context
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		native = ctx
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}}, nil
	}))
	grant()
	canceled, cancel := context.WithCancel(run)
	cancel()
	require.ErrorIs(t, h.activateCaptureProtocolPass(canceled), context.Canceled)
	require.Nil(t, native, "canceled setup must not invoke the factory")
	setup, cancelSetup := context.WithTimeout(run, time.Second)
	defer cancelSetup()
	require.NoError(t, h.activateCaptureProtocolPass(setup))
	cancelSetup()
	require.NoError(t, native.Err(), "successful native ownership outlives its setup deadline")
	cancelRun()
	require.ErrorIs(t, native.Err(), context.Canceled)
	require.NoError(t, h.CloseCaptureProtocolPass())
}

func TestCanceledDeferredCaptureProtocolPassJoinsPartialOwner(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	entered, joined := make(chan struct{}), make(chan struct{})
	starts := 0
	cleanupFailure := errors.New("partial native cleanup failed")
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		close(entered)
		<-ctx.Done()
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Start: func() { starts++ }, Close: func() error {
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			close(joined)
			return cleanupFailure
		}}, ctx.Err()
	}))
	grant()
	setup, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.activateCaptureProtocolPass(setup) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("native construction did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, cleanupFailure)
	case <-time.After(time.Second):
		t.Fatal("canceled construction did not join")
	}
	select {
	case <-joined:
	default:
		t.Fatal("setup returned before the partial owner's cleanup completed")
	}
	require.Zero(t, starts)
	require.Nil(t, h.packetProcessor)
	require.Nil(t, h.captureProtocols.current)
	require.True(t, h.hasCaptureProtocolPassFactory())
	require.NoError(t, h.ctx.Err())
}

func TestDeferredCaptureProtocolPassRearmRequiresCurrentGrant(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	var owners []*protocolPassTestProcessor
	closes := 0
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		p := &protocolPassTestProcessor{}
		owners = append(owners, p)
		return CaptureProtocolPass{Processor: p, Close: func() error {
			require.True(t, p.finished, "joined EOF precedes replacement")
			closes++
			return nil
		}}, nil
	}))
	grant()
	require.NoError(t, h.activateCaptureProtocolPass(t.Context()))
	require.NoError(t, owners[0].FinishCapture(t.Context()))
	require.NoError(t, h.packetSpool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	require.ErrorIs(t, h.rearmCaptureProtocolPass(t.Context()), packetspool.ErrDestinationBlocked)
	require.Len(t, owners, 1)
	require.Zero(t, closes, "blocked replacement must not retire the current joined owner")
	grant()
	require.NoError(t, h.rearmCaptureProtocolPass(t.Context()))
	require.Len(t, owners, 2)
	require.Equal(t, 1, closes)
	require.NotSame(t, owners[0], owners[1])
	require.Same(t, owners[1], h.packetProcessor)
	require.NoError(t, owners[1].FinishCapture(t.Context()))
	require.NoError(t, h.CloseCaptureProtocolPass())
	require.Equal(t, 2, closes)
}

func TestDeferredCaptureProtocolPassBlockDuringConstructionDoesNotPublish(t *testing.T) {
	h, grant := lazyProtocolPassHunter(t)
	starts, closes := 0, 0
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, _ *Hunter) (CaptureProtocolPass, error) {
		require.NoError(t, h.packetSpool.BlockDestination(destinationaccess.ReasonPermissionDenied))
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Start: func() { starts++ }, Close: func() error {
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			closes++
			return nil
		}}, nil
	}))
	grant()
	require.ErrorIs(t, h.activateCaptureProtocolPass(t.Context()), packetspool.ErrDestinationBlocked)
	require.Zero(t, starts)
	require.Equal(t, 1, closes)
	require.Nil(t, h.packetProcessor)
	require.Nil(t, h.captureProtocols.current)
}
