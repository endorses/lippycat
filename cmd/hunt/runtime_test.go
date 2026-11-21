//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/stretchr/testify/require"
)

func TestRunHunterRuntimeUsesProtocolHooksAndCleansUp(t *testing.T) {
	wantErr := errors.New("start failed")
	setupCalled := false
	cleanupCalled := false

	err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "test"}, protocolcatalog.Spec{Name: "test", Analyzer: "test"}, hunterRuntimeHooks{
		setup: func(ctx context.Context, _ *hunter.Hunter) (func(), error) {
			setupCalled = true
			return func() {
				require.ErrorIs(t, ctx.Err(), context.Canceled, "cancel protocol workers before their cleanup")
				cleanupCalled = true
			}, nil
		},
		start: func(context.Context, *hunter.Hunter) error { return wantErr },
	})

	require.ErrorIs(t, err, wantErr)
	require.True(t, setupCalled)
	require.True(t, cleanupCalled)
}

func TestRunHunterRuntimeWrapsSetupFailure(t *testing.T) {
	wantErr := errors.New("setup failed")
	err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "test"}, protocolcatalog.MustLookup("dns"), hunterRuntimeHooks{
		setup: func(context.Context, *hunter.Hunter) (func(), error) {
			return nil, wantErr
		},
	})

	require.ErrorIs(t, err, wantErr)
	require.ErrorContains(t, err, "failed to initialize dns hunter")
}

func TestOrdinaryHunterCancellationWaitsForOwnerAndPreservesResult(t *testing.T) {
	for _, runErr := range []error{nil, errors.New("owner cleanup failed")} {
		name := "success"
		if runErr != nil {
			name = "error"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered := make(chan struct{})
			observedCancel := make(chan struct{})
			release := make(chan struct{})
			ownerReturned := make(chan struct{})
			cleaned := make(chan struct{})
			prematureCleanup := make(chan struct{}, 1)
			result := make(chan error, 1)
			go func() {
				result <- runHunterRuntimeWithContext(ctx, hunter.Config{ProcessorAddr: "processor:55555", HunterID: "test"}, protocolcatalog.MustLookup("dns"), hunterRuntimeHooks{
					setup: func(context.Context, *hunter.Hunter) (func(), error) {
						return func() {
							select {
							case <-ownerReturned:
							default:
								prematureCleanup <- struct{}{}
							}
							close(cleaned)
						}, nil
					},
					start: func(ctx context.Context, _ *hunter.Hunter) error {
						defer close(ownerReturned)
						close(entered)
						<-ctx.Done()
						close(observedCancel)
						<-release
						return runErr
					},
				})
			}()
			<-entered
			cancel()
			<-observedCancel
			// The owner is deliberately held after observing cancellation.
			// Time here is only a scheduling window, not a shutdown deadline.
			select {
			case err := <-result:
				close(release)
				t.Fatalf("runtime returned before its owner: %v", err)
			case <-time.After(30 * time.Millisecond):
			}
			close(release)
			select {
			case err := <-result:
				if runErr == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, runErr)
				}
			case <-time.After(time.Second):
				t.Fatal("runtime did not finish after owner release")
			}
			<-cleaned
			require.Empty(t, prematureCleanup)
		})
	}
}

func TestHunterRuntimeAcceptsSuccessfulOwnerReturnWithoutSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- runHunterRuntimeWithContext(ctx, hunter.Config{ProcessorAddr: "processor:55555", HunterID: "test"}, protocolcatalog.MustLookup("dns"), hunterRuntimeHooks{
			start: func(context.Context, *hunter.Hunter) error { return nil },
		})
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(time.Second):
		cancel()
		<-result
		t.Fatal("runtime ignored a successful owner return")
	}
}

func TestHunterRuntimeCapturePassCleanupWaitsForRunAndPreservesCleanupError(t *testing.T) {
	cleanupErr := errors.New("native owner cleanup failed")
	started, returned := false, false
	closed := 0
	err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "native-pass-runtime"}, protocolcatalog.MustLookup("email"), hunterRuntimeHooks{
		capturePass: func(context.Context, *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
			return hunter.CaptureProtocolPass{Processor: &runtimeNativeProcessor{}, Start: func() { started = true }, Close: func() error {
				require.True(t, returned, "native cleanup must follow joined Start")
				closed++
				if closed == 1 {
					return cleanupErr
				}
				return nil
			}}, nil
		},
		start: func(context.Context, *hunter.Hunter) error { require.True(t, started); returned = true; return nil },
	})
	require.ErrorIs(t, err, cleanupErr)
	require.Equal(t, 2, closed, "Hunter.Close retries the previously failed native cleanup")
}

func TestHunterRuntimePreservesCloseRetryFailureAndRunError(t *testing.T) {
	for _, startErr := range []error{nil, errors.New("capture owner failed")} {
		name := "successful_run"
		if startErr != nil {
			name = "failed_run"
		}
		t.Run(name, func(t *testing.T) {
			firstCleanupErr := errors.New("first native cleanup failed")
			closeErr := errors.New("native cleanup retry failed")
			closed := 0
			err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "native-close-failure"}, protocolcatalog.MustLookup("email"), hunterRuntimeHooks{
				capturePass: func(context.Context, *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
					return hunter.CaptureProtocolPass{Processor: &runtimeNativeProcessor{}, Close: func() error {
						closed++
						if closed == 1 {
							return firstCleanupErr
						}
						return closeErr
					}}, nil
				},
				start: func(context.Context, *hunter.Hunter) error { return startErr },
			})
			require.ErrorIs(t, err, firstCleanupErr)
			require.ErrorIs(t, err, closeErr, "Hunter.Close failures must remain visible to the caller")
			if startErr != nil {
				require.ErrorIs(t, err, startErr, "cleanup must preserve the original run failure")
			}
			require.Equal(t, 2, closed)
		})
	}
}

type runtimeNativeProcessor struct{}

func (*runtimeNativeProcessor) ProcessPacket(capture.PacketInfo) bool { return false }

type runtimeCleanupOwner struct {
	cancel    context.CancelFunc
	done      <-chan struct{}
	steps     chan string
	passErr   error
	closeErr  error
	passClose func() error
}

func (o *runtimeCleanupOwner) CancelAcceptedWork()      { o.cancel() }
func (o *runtimeCleanupOwner) RunDone() <-chan struct{} { return o.done }
func (o *runtimeCleanupOwner) CloseCaptureProtocolPass() error {
	if o.passClose != nil {
		return o.passClose()
	}
	o.steps <- "pass"
	return o.passErr
}
func (o *runtimeCleanupOwner) Close() error {
	o.steps <- "stores"
	return o.closeErr
}

func TestHunterRuntimeCleanupRetainsOwnershipUntilRunJoins(t *testing.T) {
	accepted, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	owner := &runtimeCleanupOwner{cancel: cancel, done: done, steps: make(chan string, 3)}
	err := retireHunterRuntime(owner, func() { owner.steps <- "protocol" }, true)
	require.NoError(t, err, "a pending join must not replace the returned deadline result")
	require.ErrorIs(t, accepted.Err(), context.Canceled)
	require.Empty(t, owner.steps, "no cleanup may release resources still owned by the run")
	close(done)
	for _, step := range []string{"protocol", "stores"} {
		select {
		case actual := <-owner.steps:
			require.Equal(t, step, actual)
		case <-time.After(5 * time.Second):
			t.Fatal("cleanup did not resume after the owner joined")
		}
	}
}

func TestHunterRuntimeJoinedCleanupPreservesErrors(t *testing.T) {
	for _, started := range []bool{false, true} {
		name := "not_started"
		if started {
			name = "joined"
		}
		t.Run(name, func(t *testing.T) {
			accepted, cancel := context.WithCancel(t.Context())
			defer cancel()
			owner := &runtimeCleanupOwner{cancel: cancel, steps: make(chan string, 3), passErr: errors.New("native cleanup"), closeErr: errors.New("store cleanup")}
			if started {
				done := make(chan struct{})
				close(done)
				owner.done = done
				owner.closeErr = errors.Join(owner.passErr, owner.closeErr)
			}
			err := retireHunterRuntime(owner, func() {
				require.ErrorIs(t, accepted.Err(), context.Canceled)
				owner.steps <- "protocol"
			}, true)
			require.ErrorIs(t, err, owner.passErr)
			require.ErrorIs(t, err, owner.closeErr)
			steps := []string{"protocol", "pass", "stores"}
			if started {
				steps = []string{"protocol", "stores"}
			}
			for _, step := range steps {
				require.Equal(t, step, <-owner.steps)
			}
		})
	}
}

func TestHunterRuntimeJoinedOwnerDoesNotRetryNativeClose(t *testing.T) {
	_, cancel := context.WithCancel(t.Context())
	defer cancel()
	joined := make(chan struct{})
	close(joined)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	nativeErr := errors.New("native cleanup result already recorded by run")
	owner := &runtimeCleanupOwner{cancel: cancel, done: joined, steps: make(chan string, 1), closeErr: nativeErr,
		passClose: func() error { close(entered); <-release; return nativeErr },
	}
	result, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		result <- retireHunterRuntime(owner, nil, true)
	}()
	t.Cleanup(func() {
		unblock()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("runtime cleanup test owner did not finish")
		}
	})
	select {
	case <-entered:
		t.Fatal("CLI retried native close after the actual owner joined")
	case err := <-result:
		require.ErrorIs(t, err, nativeErr, "cached native cleanup failure must remain visible")
	case <-time.After(5 * time.Second):
		t.Fatal("CLI did not return the cached cleanup result")
	}
	require.Equal(t, "stores", <-owner.steps)
}

func TestHunterRuntimeRequestStopPreservesPreparedNativeLifetime(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var accepted, native context.Context
	err := runHunterRuntimeWithContext(ctx, hunter.Config{ProcessorAddr: "processor:55555", HunterID: "prepared-native-lifetime"}, protocolcatalog.MustLookup("email"), hunterRuntimeHooks{
		setup: func(ctx context.Context, _ *hunter.Hunter) (func(), error) {
			accepted = ctx
			return func() { require.ErrorIs(t, accepted.Err(), context.Canceled) }, nil
		},
		capturePass: func(ctx context.Context, _ *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
			native = ctx
			return hunter.CaptureProtocolPass{Processor: &runtimeNativeProcessor{}, Close: func() error {
				require.ErrorIs(t, native.Err(), context.Canceled)
				return nil
			}}, nil
		},
		start: func(request context.Context, _ *hunter.Hunter) error {
			stop()
			require.ErrorIs(t, request.Err(), context.Canceled)
			require.NoError(t, accepted.Err(), "request stop must not cancel accepted protocol workers")
			require.NoError(t, native.Err(), "the prepared native owner must retain its accepted lifetime")
			return nil
		},
	})
	require.NoError(t, err)
	require.ErrorIs(t, accepted.Err(), context.Canceled)
	require.ErrorIs(t, native.Err(), context.Canceled)
}

func TestHunterRuntimeRegisteredCleanupStaysOwnedAcrossDeadline(t *testing.T) {
	request, stop := context.WithCancel(t.Context())
	stop()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var calls atomic.Int64
	var owner *hunter.Hunter
	result := make(chan error, 1)
	go func() {
		result <- runHunterRuntimeWithContext(request, hunter.Config{
			ProcessorAddr: "127.0.0.1:1", HunterID: "runtime-cleanup-owner",
			ShutdownDrainTimeout: 20 * time.Millisecond, ShutdownTimeout: 100 * time.Millisecond,
		}, protocolcatalog.MustLookup("dns"), hunterRuntimeHooks{
			setup: func(_ context.Context, h *hunter.Hunter) (func(), error) {
				owner = h
				return func() {
					calls.Add(1)
					close(entered)
					<-release
				}, nil
			},
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("actual run did not enter its registered cleanup")
	}
	joined := owner.RunDone()
	require.NotNil(t, joined)
	select {
	case <-joined:
		t.Fatal("blocked registered cleanup cannot report a joined owner")
	default:
	}
	select {
	case err := <-result:
		var shutdownErr *huntershutdown.Error
		require.ErrorAs(t, err, &shutdownErr)
		require.Equal(t, huntershutdown.DeadlineExceeded, shutdownErr.Outcome)
		require.False(t, shutdownErr.OwnerJoined)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("configured total deadline did not release the caller")
	}
	require.Equal(t, int64(1), calls.Load())
	require.ErrorIs(t, owner.Close(), hunter.ErrHunterRunning, "deadline return must retain exclusive ownership")
	unblock()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("actual cleanup owner did not join after release")
	}
	require.NoError(t, owner.Close())
	require.Equal(t, int64(1), calls.Load(), "CLI fallback must not repeat the registered cleanup")
}
