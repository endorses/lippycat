//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter"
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
