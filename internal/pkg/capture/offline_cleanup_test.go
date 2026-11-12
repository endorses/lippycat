package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type offlineFaultCloser struct {
	owner io.Closer
	fail  func() error
}

func (c *offlineFaultCloser) Close() error {
	if err := c.fail(); err != nil {
		return err
	}
	return c.owner.Close()
}

func cleanupFaultContext(ctx context.Context, fail func() error) context.Context {
	return context.WithValue(ctx, offlineReaderCloseWrapperKey{}, func(owner io.Closer) io.Closer { return &offlineFaultCloser{owner: owner, fail: fail} })
}

func TestOfflineConstructorFailureRetainsReachableCleanup(t *testing.T) {
	limits := smallReaderLimits()
	ctx, err := WithOfflineReaderLimits(t.Context(), limits)
	require.NoError(t, err)
	failure := errors.New("constructor close failure")
	var calls int
	ctx = cleanupFaultContext(ctx, func() error {
		calls++
		if calls <= 2 {
			return failure
		}
		return nil
	})
	c, err := openLimitedCursor(t, ctx, []byte("not a capture"))
	require.Nil(t, c)
	require.ErrorIs(t, err, failure)
	var owned *OfflineCleanupError
	require.ErrorAs(t, err, &owned)
	require.True(t, owned.Pending())
	require.Positive(t, readerBytes(ctx))
	retryErr := RetryOfflineCleanup(err)
	require.ErrorIs(t, retryErr, failure)
	var again *OfflineCleanupError
	require.ErrorAs(t, retryErr, &again)
	require.Same(t, owned, again)
	require.NoError(t, RetryOfflineCleanup(retryErr))
	require.False(t, owned.Pending())
	require.Zero(t, readerBytes(ctx))
	require.ErrorIs(t, err, failure, "successful cleanup cannot erase the original source failure")
}

func TestOfflineRunnerCleanupOwnerSurvivesEOFFaultAndCancel(t *testing.T) {
	for _, mode := range []string{"EOF", "fault", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			limits := smallReaderLimits()
			ctx, err := WithOfflineReaderLimits(t.Context(), limits)
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			failure := errors.New("execution close failure")
			calls := 0
			ctx = cleanupFaultContext(ctx, func() error {
				calls++
				if calls == 2 || calls == 3 {
					return failure
				}
				return nil
			})
			raw := provenanceCapture(t, layers.LinkTypeRaw, [][]byte{multidomainUDP(t, layers.LinkTypeRaw, 2000, "prefix")}, false, false)
			if mode == "fault" {
				raw = append(raw, 1)
			}
			path := multidomainPath(t, raw)
			accepted := 0
			err = RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{}, func(consumerCtx context.Context, input <-chan PacketInfo) error {
				for packet := range input {
					accepted++
					packet.ReleaseForwardingPayload()
					if mode == "cancel" {
						cancel()
						return consumerCtx.Err()
					}
				}
				return nil
			})
			require.Equal(t, 1, accepted)
			require.ErrorIs(t, err, failure)
			if mode == "fault" {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
			if mode == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
			}
			var owned *OfflineCleanupError
			require.ErrorAs(t, err, &owned)
			require.True(t, owned.Pending())
			require.Positive(t, readerBytes(ctx))
			require.ErrorIs(t, RetryOfflineCleanup(err), failure)
			require.NoError(t, RetryOfflineCleanup(err))
			require.False(t, owned.Pending())
			require.Zero(t, readerBytes(ctx))
		})
	}
}

func TestOfflineMergeRetainsEveryFailedCursorCleanup(t *testing.T) {
	limits := smallReaderLimits()
	ctx, err := WithOfflineReaderLimits(t.Context(), limits)
	require.NoError(t, err)
	failure := errors.New("merge close failure")
	ctx = context.WithValue(ctx, offlineReaderCloseWrapperKey{}, func(owner io.Closer) io.Closer {
		calls := 0
		return &offlineFaultCloser{owner: owner, fail: func() error {
			calls++
			if calls == 1 {
				return failure
			}
			return nil
		}}
	})
	paths := []string{writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)}), writeTimestampedTestPCAP(t, []time.Time{time.Unix(2, 0)})}
	accepted := 0
	err = RunOfflineOrderedStream(ctx, offlineTestDevices(t, paths...), "", func(_ context.Context, input <-chan PacketInfo) error {
		for range input {
			accepted++
		}
		return nil
	})
	require.ErrorIs(t, err, failure)
	require.Equal(t, 2, accepted)
	require.Positive(t, readerBytes(ctx))
	require.NoError(t, RetryOfflineCleanup(fmt.Errorf("joined result: %w", err)))
	require.Zero(t, readerBytes(ctx))
}

func TestOfflineCleanupErrorConcurrentRetryAndOriginalCause(t *testing.T) {
	original := errors.New("original failure")
	var calls atomic.Int32
	err := NewOfflineCleanupError(original, &offlineFaultCloser{owner: io.NopCloser(nil), fail: func() error { calls.Add(1); return nil }})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if retryErr := RetryOfflineCleanup(errors.Join(err, err)); retryErr != nil {
				t.Error(retryErr)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, calls.Load())
	require.ErrorIs(t, err, original)
	var owned *OfflineCleanupError
	require.ErrorAs(t, err, &owned)
	require.False(t, owned.Pending())
	require.NoError(t, RetryOfflineCleanup(io.EOF))
	require.Nil(t, NewOfflineCleanupError(nil, io.NopCloser(nil)))
	require.Same(t, original, NewOfflineCleanupError(original, nil))
}

func TestOfflineSortedReaderCleanupUsesExistingStorageLedger(t *testing.T) {
	limits := smallReaderLimits()
	ctx, err := WithOfflineReaderLimits(t.Context(), limits)
	require.NoError(t, err)
	storage := sortTestStorage(t, 1<<20)
	failure := errors.New("sorted reader close failure")
	calls := 0
	ctx = cleanupFaultContext(ctx, func() error {
		calls++
		if calls <= 2 {
			return failure
		}
		return nil
	})
	devices := offlineTestDevices(t, writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)}))
	cleanup, err := RunOfflineSortedStream(ctx, devices, "", storage, nil, func(_ context.Context, input <-chan PacketInfo) error {
		for range input {
		}
		return nil
	})
	require.ErrorIs(t, err, failure)
	require.Nil(t, cleanup, "scratch cleanup succeeds independently of failed reader retirement")
	require.Positive(t, readerBytes(ctx))
	require.Positive(t, storage.Resources().InFlightBytes)
	require.Zero(t, storage.Resources().DiskBytes)
	require.ErrorIs(t, RetryOfflineCleanup(err), failure)
	require.NoError(t, RetryOfflineCleanup(err))
	require.Zero(t, readerBytes(ctx))
	require.Zero(t, storage.Resources().InFlightBytes)
}

func TestOfflineLocatorCleanupReturnsBeforeRegistryLeaseJoin(t *testing.T) {
	limits := smallReaderLimits()
	ctx, err := WithOfflineReaderLimits(t.Context(), limits)
	require.NoError(t, err)
	storage := sortTestStorage(t, 1<<20)
	failure := errors.New("locator reader close failure")
	calls := 0
	ctx = cleanupFaultContext(ctx, func() error {
		calls++
		if calls <= 2 {
			return failure
		}
		return nil
	})
	devices := offlineTestDevices(t, writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)}))
	prepared, err := PrepareOfflineLocatorStream(ctx, devices, "", storage, nil)
	require.ErrorIs(t, err, failure)
	require.NotNil(t, prepared, "registry remains owned until its failed scan lease retires")
	require.Positive(t, readerBytes(ctx))
	var owned *OfflineCleanupError
	require.ErrorAs(t, err, &owned)
	require.True(t, owned.Pending())
	require.NoError(t, prepared.Close())
	require.False(t, owned.Pending())
	require.Zero(t, readerBytes(ctx))
	require.Zero(t, storage.Resources().InFlightBytes)
	require.Zero(t, storage.Resources().DiskBytes)
	require.NoError(t, RetryOfflineCleanup(err))
	require.NoError(t, prepared.Close())
}

func TestOfflineCleanupRetriesRepeatedErrorOwnerOncePerBoundary(t *testing.T) {
	failure := errors.New("still owned")
	calls := 0
	err := NewOfflineCleanupError(failure, &offlineFaultCloser{owner: io.NopCloser(nil), fail: func() error {
		calls++
		if calls == 1 {
			return failure
		}
		return nil
	}})
	sourceError := errors.Join(fmt.Errorf("runtime: %w", err), fmt.Errorf("terminal: %w", err))
	require.ErrorIs(t, RetryOfflineCleanup(sourceError), failure)
	require.Equal(t, 1, calls)
	require.NoError(t, RetryOfflineCleanup(sourceError))
	require.Equal(t, 2, calls)
}
