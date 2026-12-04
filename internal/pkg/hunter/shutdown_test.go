//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func shutdownTestWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("owner barrier did not settle")
	}
}

func shutdownTestTimers(t *testing.T, clock *manualclock.Clock) {
	t.Helper()
	for range 2 {
		select {
		case <-clock.Scheduled:
		case <-time.After(5 * time.Second):
			t.Fatal("deadline timers were not installed")
		}
	}
}

func TestShutdownDeadlineRetainsExclusiveStoreUntilActualOwnerJoins(t *testing.T) {
	clock := manualclock.New()
	h := &Hunter{shutdownClock: clock}
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- h.startOwned(request, func(context.Context) error {
			close(entered)
			<-release // models a contextless resource owner inside cleanup
			return spool.Close()
		})
	}()
	shutdownTestWait(t, entered)
	cancel()
	shutdownTestWait(t, h.shutdown.Load().coordinator.StopRequested())
	shutdownTestTimers(t, clock)
	clock.Advance(5*time.Second - time.Nanosecond)
	require.NoError(t, h.ctx.Err(), "accepted workers retain their original lifetime during drain")
	require.True(t, h.shutdownPublicationAllowed())
	h.requestShutdown()
	clock.Advance(time.Nanosecond)
	require.False(t, h.shutdownPublicationAllowed(), "clock admission refuses ready work at the exact boundary")
	shutdownTestWait(t, h.ctx.Done())
	clock.Advance(5*time.Second - time.Nanosecond)
	h.requestShutdown()
	select {
	case <-result:
		t.Fatal("total budget ended early")
	default:
	}
	clock.Advance(time.Nanosecond)
	var shutdownErr *huntershutdown.Error
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorAs(t, err, &shutdownErr)
		require.False(t, shutdownErr.OwnerJoined)
	case <-time.After(5 * time.Second):
		t.Fatal("total deadline did not return")
	}
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	select {
	case <-h.RunDone():
		t.Fatal("deadline claimed an actual join")
	default:
	}
	other, err := packetspool.Open(config)
	if other != nil {
		require.NoError(t, other.Close())
	}
	require.ErrorIs(t, err, securestore.ErrLocked)
	close(release)
	shutdownTestWait(t, h.RunDone())
	require.NoError(t, h.Close())
	other, err = packetspool.Open(config)
	require.NoError(t, err)
	require.NoError(t, other.Close())
}

func TestShutdownCompletedOwnerDoesNotConsumeRemainingTotalBudget(t *testing.T) {
	clock := manualclock.New()
	h := &Hunter{shutdownClock: clock}
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- h.startOwned(request, func(context.Context) error {
			close(entered)
			<-h.shutdown.Load().coordinator.StopRequested()
			require.NoError(t, h.ctx.Err())
			return nil
		})
	}()
	shutdownTestWait(t, entered)
	cancel()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("settled owner did not return")
	}
	shutdownTestWait(t, h.RunDone())
	clock.Advance(time.Hour)
	require.False(t, h.shutdown.Load().coordinator.TotalExpired(), "late observation preserves actual completion time")
}

func TestShutdownDeliveryFailurePreservesExpiredDrainDeadline(t *testing.T) {
	for _, expired := range []bool{false, true} {
		clock := manualclock.New()
		coordinator, err := huntershutdown.New(huntershutdown.Limits{}, clock)
		require.NoError(t, err)
		coordinator.Stop()
		shutdownTestTimers(t, clock)
		if expired {
			clock.Advance(5 * time.Second)
		}
		coordinator.Complete()

		// A sender can report an unsettled queue without the deadline error
		// when its transport retires at the drain boundary.
		state := &hunterShutdownState{coordinator: coordinator, drainErr: forwarding.ErrDeliveryIncomplete}
		result := (&Hunter{}).shutdownResult(state, true)
		require.ErrorIs(t, result, huntershutdown.ErrIncompleteDelivery)
		require.ErrorIs(t, result, forwarding.ErrDeliveryIncomplete)
		require.Equal(t, expired, errors.Is(result, context.DeadlineExceeded))
	}
}

func TestShutdownCommandCleanupFailurePreservesOriginalCause(t *testing.T) {
	for _, sourceFailed := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleanup", true: "source and cleanup"}[sourceFailed], func(t *testing.T) {
			h := &Hunter{}
			cleanupCause, sourceCause := errors.New("command cleanup failed"), errors.New("original source failed")
			calls := 0
			require.NoError(t, h.ConfigureRunCleanup(func() error { calls++; return cleanupCause }))
			err := h.startOwned(t.Context(), func(context.Context) error {
				if sourceFailed {
					return sourceCause
				}
				return nil
			})
			require.ErrorIs(t, err, huntershutdown.ErrCleanupFailure)
			require.ErrorIs(t, err, cleanupCause)
			if sourceFailed {
				require.ErrorIs(t, err, sourceCause)
			}
			require.Equal(t, 1, calls, "the actual run owns cleanup exactly once")
			require.NoError(t, h.Close(), "later resource release does not repeat command cleanup")
			require.Equal(t, 1, calls)
		})
	}
}

func TestShutdownAuthorityChangeAbortsAcceptedPublication(t *testing.T) {
	h := &Hunter{}
	err := h.startOwned(t.Context(), func(context.Context) error {
		h.requestShutdown()
		err := h.guardShutdownPolicy()
		require.Error(t, err)
		require.False(t, h.shutdownPublicationAllowed())
		require.ErrorIs(t, h.ctx.Err(), context.Canceled)
		return err
	})
	require.ErrorContains(t, err, "authority change")
}

func TestShutdownDuringNativePassRetirementCannotConstructSuccessor(t *testing.T) {
	h := shutdownPolicyOwner(t)
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOwner := sync.OnceFunc(func() { close(release) })
	defer releaseOwner()
	calls := 0
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(context.Context, *Hunter) (CaptureProtocolPass, error) {
		calls++
		return CaptureProtocolPass{Processor: &protocolPassTestProcessor{}, Close: func() error { close(entered); <-release; return nil }}, nil
	}))
	result := make(chan error, 1)
	go func() { result <- h.rearmCaptureProtocolPass(h.ctx) }()
	shutdownTestWait(t, entered)
	h.requestShutdown()
	releaseOwner()
	select {
	case err := <-result:
		require.ErrorIs(t, err, huntercapture.ErrCaptureAdmissionStopped)
	case <-time.After(5 * time.Second):
		t.Fatal("native retirement did not join")
	}
	require.Equal(t, 1, calls, "a completed old owner cannot construct a successor after stop")
	require.NoError(t, h.CloseCaptureProtocolPass())
}

func TestShutdownPublishedCanceledPolicyRemainsTerminal(t *testing.T) {
	for _, stopDuring := range []bool{false, true} {
		t.Run(map[bool]string{false: "published cancellation", true: "stop during publication"}[stopDuring], func(t *testing.T) {
			h := shutdownPolicyOwner(t)
			cause := &sharedfilter.PolicyPublicationError{Err: context.Canceled}
			apply := h.fencePublishedPolicyFailure(func() error {
				if stopDuring {
					h.requestShutdown()
				}
				return cause
			})
			require.Same(t, cause, apply())
			require.Same(t, cause, h.terminalError(), "a committed policy failure cannot become benign stop cancellation")
			require.False(t, h.shutdownPublicationAllowed())
			require.False(t, h.shutdownEventPublicationAllowed(), "cleanup metadata cannot use unusable authority")
		})
	}
}
