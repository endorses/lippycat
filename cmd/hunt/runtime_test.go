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
		setup: func(_ context.Context, ctx context.Context, _ *hunter.Hunter) (func() error, error) {
			setupCalled = true
			return func() error {
				require.ErrorIs(t, ctx.Err(), context.Canceled, "cancel protocol workers before their cleanup")
				cleanupCalled = true
				return nil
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
		setup: func(context.Context, context.Context, *hunter.Hunter) (func() error, error) {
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
					setup: func(context.Context, context.Context, *hunter.Hunter) (func() error, error) {
						return func() error {
							select {
							case <-ownerReturned:
							default:
								prematureCleanup <- struct{}{}
							}
							close(cleaned)
							return nil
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
	var steps []string
	err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "native-pass-runtime"}, protocolcatalog.MustLookup("email"), hunterRuntimeHooks{
		beforeNew: func(context.Context, context.Context, *hunter.Config) (func() error, error) {
			return func() error { steps = append(steps, "session"); return nil }, nil
		},
		setup: func(context.Context, context.Context, *hunter.Hunter) (func() error, error) {
			return func() error { steps = append(steps, "setup"); return nil }, nil
		},
		capturePass: func(context.Context, *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
			return hunter.CaptureProtocolPass{Processor: &runtimeNativeProcessor{}, Start: func() { started = true }, Close: func() error {
				require.True(t, returned, "native cleanup must follow joined Start")
				closed++
				steps = append(steps, "native")
				if closed == 1 {
					return cleanupErr
				}
				return nil
			}}, nil
		},
		start: func(context.Context, *hunter.Hunter) error { require.True(t, started); returned = true; return nil },
	})
	require.ErrorIs(t, err, cleanupErr)
	require.Equal(t, 2, closed, "owned resource cleanup retries the previously failed native close")
	require.Equal(t, []string{"native", "native", "setup", "session"}, steps, "native retries must finish before releasing their shared admission session")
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

func TestHunterRuntimeRequestStopPreservesPreparedNativeLifetime(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var accepted, native context.Context
	err := runHunterRuntimeWithContext(ctx, hunter.Config{ProcessorAddr: "processor:55555", HunterID: "prepared-native-lifetime"}, protocolcatalog.MustLookup("email"), hunterRuntimeHooks{
		setup: func(_ context.Context, ctx context.Context, _ *hunter.Hunter) (func() error, error) {
			accepted = ctx
			return func() error { require.ErrorIs(t, accepted.Err(), context.Canceled); return nil }, nil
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
	defer stop()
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
			setup: func(_ context.Context, _ context.Context, h *hunter.Hunter) (func() error, error) {
				owner = h
				return func() error {
					calls.Add(1)
					close(entered)
					<-release
					return nil
				}, nil
			},
			start: func(context.Context, *hunter.Hunter) error { stop(); return nil },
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

func TestHunterRuntimeRetainsCleanupReturnedWithSetupFailure(t *testing.T) {
	setupErr, cleanupErr := errors.New("partial setup"), errors.New("partial cleanup")
	var steps []string
	err := runHunterRuntime(hunter.Config{ProcessorAddr: "processor:55555", HunterID: "partial-setup"}, protocolcatalog.MustLookup("dns"), hunterRuntimeHooks{
		beforeNew: func(context.Context, context.Context, *hunter.Config) (func() error, error) {
			return func() error { steps = append(steps, "before cleanup"); return nil }, nil
		},
		setup: func(context.Context, context.Context, *hunter.Hunter) (func() error, error) {
			return func() error { steps = append(steps, "setup cleanup"); return cleanupErr }, setupErr
		},
		start: func(context.Context, *hunter.Hunter) error { t.Error("failed setup entered run"); return nil },
	})
	require.ErrorIs(t, err, setupErr)
	require.ErrorIs(t, err, cleanupErr)
	require.Equal(t, []string{"setup cleanup", "before cleanup"}, steps)
}

func TestHunterRuntimeStopDuringPreparationRetainsActualOwner(t *testing.T) {
	for _, phase := range []string{"before constructor", "setup", "capture factory"} {
		t.Run(phase, func(t *testing.T) {
			request, stop := context.WithCancel(t.Context())
			defer stop()
			entered, release, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var started, cleanupCalls atomic.Int32
			var owner *hunter.Hunter
			var setupContext context.Context
			block := func(setup context.Context) {
				setupContext = setup
				close(entered)
				<-release
			}
			cleanup := func() error { cleanupCalls.Add(1); close(cleaned); return nil }
			hooks := hunterRuntimeHooks{start: func(context.Context, *hunter.Hunter) error { started.Add(1); return nil }}
			switch phase {
			case "before constructor":
				hooks.beforeNew = func(setup, _ context.Context, _ *hunter.Config) (func() error, error) {
					block(setup)
					return cleanup, nil
				}
				hooks.setup = func(context.Context, context.Context, *hunter.Hunter) (func() error, error) {
					t.Error("stopped preconstruction entered setup")
					return nil, nil
				}
			case "setup":
				hooks.setup = func(setup, _ context.Context, h *hunter.Hunter) (func() error, error) {
					owner = h
					block(setup)
					return cleanup, nil
				}
			case "capture factory":
				hooks.capturePass = func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
					owner = h
					block(ctx)
					return hunter.CaptureProtocolPass{Processor: &runtimeNativeProcessor{}, Close: cleanup}, nil
				}
			}
			result := make(chan error, 1)
			go func() {
				result <- runHunterRuntimeWithContext(request, hunter.Config{
					ProcessorAddr: "processor:55555", HunterID: "held-preparation",
					ShutdownDrainTimeout: 20 * time.Millisecond, ShutdownTimeout: 100 * time.Millisecond,
				}, protocolcatalog.MustLookup("dns"), hooks)
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("preparation did not enter")
			}
			stop()
			select {
			case <-setupContext.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("setup did not observe cancellation")
			}
			select {
			case err := <-result:
				var outcome *huntershutdown.Error
				require.ErrorAs(t, err, &outcome)
				require.Equal(t, huntershutdown.DeadlineExceeded, outcome.Outcome)
				require.False(t, outcome.OwnerJoined)
			case <-time.After(5 * time.Second):
				t.Fatal("total deadline did not release the caller during setup")
			}
			require.Zero(t, cleanupCalls.Load(), "deadline return cannot close resources beneath setup")
			if owner != nil {
				require.ErrorIs(t, owner.Close(), hunter.ErrHunterRunning)
			}
			unblock()
			select {
			case <-cleaned:
			case <-time.After(5 * time.Second):
				t.Fatal("partial setup owner did not clean up after release")
			}
			if owner != nil {
				select {
				case <-owner.RunDone():
				case <-time.After(5 * time.Second):
					t.Fatal("actual owner did not join")
				}
				require.NoError(t, owner.Close())
			}
			require.Zero(t, started.Load(), "late preparation cannot start capture after stop")
			require.EqualValues(t, 1, cleanupCalls.Load())
		})
	}
}
