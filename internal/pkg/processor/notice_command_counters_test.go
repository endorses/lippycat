//go:build processor || tap || all

package processor

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestNoticeCommandCountersActualBoundaries(t *testing.T) {
	for _, name := range []string{"completed", "failed", "dropped", "duplicate", "ignored"} {
		t.Run(name, func(t *testing.T) {
			command := "true"
			if name == "failed" {
				command = "exit 7"
			}
			sink := newCommandSink(t, command, commandSinkConfig())
			if name == "duplicate" {
				require.NoError(t, sink.HandleLocalNotice(t.Context(), commandSinkNotice(1)))
				require.NoError(t, sink.Flush(t.Context()))
			}
			sink.mu.Lock()
			var counter *uint64
			switch name {
			case "completed":
				counter = &sink.stats.Completed
			case "failed":
				counter = &sink.stats.Failed
			case "dropped":
				counter = &sink.stats.Dropped
			case "duplicate":
				counter = &sink.stats.Duplicate
			case "ignored":
				counter = &sink.stats.Ignored
			}
			*counter = math.MaxUint64 - 1
			epoch := sink.stats.CounterEpoch
			sink.addCounterLocked(counter, 0)
			sink.mu.Unlock()
			require.NotEmpty(t, epoch)
			require.False(t, sink.Stats().CountersSaturated)
			for i := 0; i < 2; i++ {
				notice := commandSinkNotice(uint64(i + 2))
				switch name {
				case "dropped":
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					require.ErrorIs(t, sink.HandleLocalNotice(ctx, notice), context.Canceled)
				case "duplicate":
					require.NoError(t, sink.HandleLocalNotice(t.Context(), commandSinkNotice(1)))
				case "ignored":
					notice.DetectorNodeID = "other-owner"
					require.NoError(t, sink.HandleLocalNotice(t.Context(), notice))
				default:
					require.NoError(t, sink.HandleLocalNotice(t.Context(), notice))
				}
				require.NoError(t, sink.Flush(t.Context()))
				stats := sink.Stats()
				require.Equal(t, epoch, stats.CounterEpoch)
				require.Equal(t, i == 1, stats.CountersSaturated)
				sink.mu.Lock()
				value := *counter
				admitted, finished := sink.admitted, sink.finished
				sink.mu.Unlock()
				require.Equal(t, uint64(math.MaxUint64), value)
				require.Equal(t, admitted, finished, "diagnostic saturation must not change Flush completion authority")
				require.Zero(t, stats.Queued)
			}
			sink.mu.Lock()
			before := sink.stats
			sink.addCounterLocked(counter, 0)
			after := sink.stats
			sink.mu.Unlock()
			require.Equal(t, before, after, "zero delta cannot clear sticky saturation")
		})
	}
}

func TestNoticeCommandCountersCanceledCleanupPreservesFlush(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "running")
	config := commandSinkConfig()
	config.QueueSize = 1
	sink := newCommandSink(t, "printf ready > "+shellEscape(ready)+"; exec sleep 30", config)
	require.NoError(t, sink.HandleLocalNotice(t.Context(), commandSinkNotice(1)))
	require.Eventually(t, func() bool { _, err := os.Stat(ready); return err == nil }, 5*time.Second, time.Millisecond)
	require.NoError(t, sink.HandleLocalNotice(t.Context(), commandSinkNotice(2)))
	sink.mu.Lock()
	sink.stats.Dropped = math.MaxUint64 - 1
	epoch := sink.stats.CounterEpoch
	sink.mu.Unlock()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, sink.Close(canceled), context.Canceled)
	require.NoError(t, sink.Flush(t.Context()))
	stats := sink.Stats()
	require.Equal(t, epoch, stats.CounterEpoch)
	require.True(t, stats.CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), stats.Dropped)
	require.Zero(t, stats.Queued)
	require.Equal(t, 2, stats.Identities)
	sink.mu.Lock()
	admitted, finished, workerDone := sink.admitted, sink.finished, sink.workerDone
	sink.mu.Unlock()
	require.EqualValues(t, 2, admitted)
	require.Equal(t, admitted, finished)
	require.True(t, workerDone)
}

func TestNoticeCommandCountersPassiveLifetimeAndConcurrentSnapshots(t *testing.T) {
	var absent *NoticeCommandSink
	require.Equal(t, NoticeCommandSinkStats{}, absent.Stats())
	var literal NoticeCommandSink
	require.Equal(t, NoticeCommandSinkStats{}, literal.Stats())
	require.Empty(t, literal.Stats().CounterEpoch)
	first := newCommandSink(t, "true", commandSinkConfig())
	second := newCommandSink(t, "true", commandSinkConfig())
	epoch := first.Stats().CounterEpoch
	require.NotEqual(t, epoch, second.Stats().CounterEpoch)
	// Wrong-authority outcomes never admit actions, and are safe to observe while
	// the actual local admission path records them concurrently.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				notice := commandSinkNotice(1)
				notice.DetectorGeneration = "other"
				if err := first.HandleLocalNotice(context.Background(), notice); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	for range 100 {
		stats := first.Stats()
		require.Equal(t, epoch, stats.CounterEpoch)
		require.Zero(t, stats.Completed)
		require.Zero(t, stats.Queued)
		require.Zero(t, stats.Identities)
	}
	wg.Wait()
	require.EqualValues(t, 400, first.Stats().Ignored)
	require.NoError(t, first.Close(t.Context()))
	require.Equal(t, epoch, first.Stats().CounterEpoch)
	// Preserve the local-only API: telemetry does not make received notices a sink.
	_, generic := any(first).(events.Sink)
	require.False(t, generic)
}
