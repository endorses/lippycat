//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestApplicationFilterOwnsReplayDetectorIndependentOfGlobalAndOtherPasses(t *testing.T) {
	before := detector.GetDefaultIfInitialized()
	clock := observationclock.NewReplay()
	first, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(first.Close)
	second, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewReplay())
	require.NoError(t, err)
	t.Cleanup(second.Close)
	require.Same(t, before, detector.GetDefaultIfInitialized())
	require.NotSame(t, first.detector, second.detector)
	require.Same(t, clock, first.detector.ObservationClock())
	at := time.Unix(100, 0)
	first.AdvanceObservation(at)
	first.AdvanceObservation(at.Add(-time.Minute))
	require.Equal(t, at, clock.Now())
	require.True(t, second.detector.ObservationClock().Now().IsZero())
	first.Close()
	require.True(t, second.detector.ObservationClock().Replay(), "retiring one capture never closes another owner")
}
