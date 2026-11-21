//go:build (processor || tap || all) && li

package processor

import (
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/stretchr/testify/require"
)

// No test using these process globals runs in parallel. Restore both the value
// and its owner marker so boundary fixtures cannot contaminate later outcomes.
func seedLIOutcome(t *testing.T, counter *liDiagnosticCounter, value uint64) {
	t.Helper()
	counter.owner.mu.Lock()
	old, saturated := counter.Load(), counter.owner.saturated
	counter.value.Store(value)
	counter.owner.saturated = false
	counter.owner.mu.Unlock()
	t.Cleanup(func() {
		counter.owner.mu.Lock()
		counter.value.Store(old)
		counter.owner.saturated = saturated
		counter.owner.mu.Unlock()
	})
}

func TestLIOwnerCountersAllProcessRecordingPointsCapIndependently(t *testing.T) {
	for name, c := range map[string]*liDiagnosticCounter{"x2 encoded": liX2Encoded, "x2 errors": liX2Errors, "x2 skipped": liX2Skipped, "x3 encoded": liX3Encoded, "x3 errors": liX3Errors, "x3 skipped": liX3Skipped, "no encoder": liNoEncoder, "late x3": liX3FinalizedSuppressed, "buffered discard": liX3BufferedDiscarded, "policy suppressed": liIRIPolicySuppressed, "policy errors": liIRIPolicyErrors} {
		t.Run(name, func(t *testing.T) {
			seedLIOutcome(t, c, math.MaxUint64-1)
			epoch := c.owner.epoch
			require.EqualValues(t, uint64(math.MaxUint64), c.Add(1))
			require.False(t, c.owner.saturated)
			require.EqualValues(t, uint64(math.MaxUint64), c.Add(0))
			require.False(t, c.owner.saturated)
			require.EqualValues(t, uint64(math.MaxUint64), c.Add(1))
			require.True(t, c.owner.saturated)
			require.EqualValues(t, uint64(math.MaxUint64), c.Load())
			require.Equal(t, epoch, c.owner.epoch)
			stats := snapshotLIEncodingCounters()
			if c.owner == liPolicyDiagnostics {
				require.True(t, stats.PolicyCountersSaturated)
			} else {
				require.True(t, stats.CountersSaturated)
			}
		})
	}
}

func TestLIOwnerCountersLifecycleBoundariesAndWarningClockStayIndependent(t *testing.T) {
	seedLIOutcome(t, liX3FinalizedSuppressed, math.MaxUint64-1)
	seedLIOutcome(t, liX3BufferedDiscarded, math.MaxUint64-1)
	old := liX3LastLateWarning.Swap(0)
	t.Cleanup(func() { liX3LastLateWarning.Store(old) })
	recordBufferedX3Discard(0)
	recordBufferedX3Discard(-1)
	require.EqualValues(t, uint64(math.MaxUint64-1), liX3BufferedDiscarded.Load())
	recordLateX3Suppression("counter-fixture", 7, "initial_admission")
	warning := liX3LastLateWarning.Load()
	require.Positive(t, warning)
	recordBufferedX3Discard(1)
	require.False(t, snapshotLIEncodingCounters().CountersSaturated)
	recordLateX3Suppression("counter-fixture", 7, "delayed_admission")
	recordBufferedX3Discard(2)
	stats := snapshotLIEncodingCounters()
	require.True(t, stats.CountersSaturated)
	require.EqualValues(t, uint64(math.MaxUint64), stats.X3FinalizedSuppressed)
	require.EqualValues(t, uint64(math.MaxUint64), stats.X3BufferedDiscarded)
	require.Equal(t, warning, liX3LastLateWarning.Load())
}

func TestLIOwnerCountersProcessOwnerSurvivesResolverAndProcessorReplacement(t *testing.T) {
	p := &Processor{liManager: li.NewManager(li.ManagerConfig{Enabled: true}, nil)}
	first := &management.ProcessorStats{}
	p.populateLIEncodingStats(first)
	require.NotNil(t, first.LiEncoding.DiagnosticCounters)
	require.NotNil(t, first.LiIriPolicy.DiagnosticCounters)
	require.NotEqual(t, first.LiEncoding.DiagnosticCounters.CounterEpoch, first.LiIriPolicy.DiagnosticCounters.CounterEpoch)
	old := liMediaDirection
	resolver := li.NewMediaDirectionResolver(li.MediaDirectionConfig{SweepInterval: -1})
	liMediaDirection = resolver
	t.Cleanup(func() { resolver.Close(); liMediaDirection = old })
	second := &management.ProcessorStats{}
	(&Processor{liManager: li.NewManager(li.ManagerConfig{Enabled: true}, nil)}).populateLIEncodingStats(second)
	require.Equal(t, first.LiEncoding.DiagnosticCounters, second.LiEncoding.DiagnosticCounters)
	require.Equal(t, first.LiIriPolicy.DiagnosticCounters, second.LiIriPolicy.DiagnosticCounters)
	require.Equal(t, resolver.Stats().CounterEpoch, second.LiEncoding.DirectionCounters.CounterEpoch)
	require.NotEqual(t, second.LiEncoding.DiagnosticCounters.CounterEpoch, second.LiEncoding.DirectionCounters.CounterEpoch)
	resolver.Close()
	require.Equal(t, second.LiEncoding.DirectionCounters.CounterEpoch, p.getLIEncodingStats().DirectionCounterEpoch)
	first.LiEncoding.DiagnosticCounters.CounterEpoch = "changed"
	first.LiIriPolicy.DiagnosticCounters.CounterEpoch = "changed"
	require.Equal(t, liEncodingDiagnostics.epoch, p.getLIEncodingStats().CounterEpoch)
	require.Equal(t, liPolicyDiagnostics.epoch, p.getLIEncodingStats().PolicyCounterEpoch)
	absent := &management.ProcessorStats{}
	(&Processor{}).populateLIEncodingStats(absent)
	require.Nil(t, absent.LiEncoding)
	require.Nil(t, absent.LiIriPolicy)
	p.populateLIEncodingStats(nil)
}

func TestLIOwnerCountersConcurrentSnapshotsDoNotSeparateOverflowMarker(t *testing.T) {
	seedLIOutcome(t, liX2Errors, math.MaxUint64-10)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				liX2Errors.Add(1)
				stats := snapshotLIEncodingCounters()
				if stats.CountersSaturated && stats.X2Errors != math.MaxUint64 {
					t.Error("overflow marker separated from its capped count")
				}
			}
		})
	}
	wg.Wait()
	require.True(t, snapshotLIEncodingCounters().CountersSaturated)
	require.EqualValues(t, uint64(math.MaxUint64), snapshotLIEncodingCounters().X2Errors)
}
