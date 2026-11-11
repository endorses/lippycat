//go:build hunter || all

package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/stretchr/testify/require"
)

func TestHunterPendingSIPAnalysisUsesOwnedReplayClock(t *testing.T) {
	clock := observationclock.NewReplay()
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	clock.Advance(at)
	cfg := *DefaultConfig()
	cfg.ObservationClock = clock
	tracker := NewCallTrackerWithConfig(&cfg)
	t.Cleanup(tracker.Shutdown)
	buffers := NewBufferManagerWithObservationClock(time.Minute, 20, clock)
	t.Cleanup(buffers.Close)
	handler := NewUDPPacketHandler(tracker, &recordingHunterForwarder{}, buffers)
	t.Cleanup(handler.Close)
	handler.cacheAnalysis("old", sipflow.ProcessResult{})
	handler.expireAnalysesCurrent()
	require.Len(t, handler.bufferedSIP, 1, "wall time cannot expire replay analysis")
	clock.Advance(at.Add(time.Minute))
	handler.expireAnalysesCurrent()
	require.Empty(t, handler.bufferedSIP, "exact deadline retires stale decisions before reuse")
	handler.cacheAnalysis("new", sipflow.ProcessResult{})
	clock.Advance(at)
	require.Len(t, handler.takeAnalyses("new"), 1, "backward input cannot lower owned progress")
}
