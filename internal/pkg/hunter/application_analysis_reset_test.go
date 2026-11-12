//go:build hunter || tap || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/stretchr/testify/require"
)

func TestApplicationResetCaptureAnalysisPreservesPolicyAndClearsPass(t *testing.T) {
	for _, backend := range []string{"cpu", "cpu-simd"} {
		t.Run(backend, func(t *testing.T) {
			clock := observationclock.NewReplay()
			af, err := NewApplicationFilterWithObservationClock(&gpuaccel.GPUConfig{Enabled: backend != "cpu", Backend: backend, PatternAlgorithm: gpuaccel.PatternAlgorithmAhoCorasick, MaxBatchSize: 8}, detector.DefaultLimits(), clock)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			if backend != "cpu" {
				require.True(t, af.enabled)
			}
			rule := &management.Filter{Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			first := matcherSnapshotSIPPacket(t, "alice")
			first.Metadata().Timestamp = time.Unix(10000, 0)
			af.AdvanceObservation(first.Metadata().Timestamp)
			matched, ids, proof := af.MatchPacketWithSelectionProof(first)
			require.True(t, matched)
			require.Equal(t, []string{"selected"}, ids)
			require.Positive(t, af.detector.Telemetry().SIPIPPairEntries)
			accelerator, generation := af.gpuAccel, af.policyGeneration
			require.NoError(t, af.ResetCaptureAnalysis())
			require.Same(t, accelerator, af.gpuAccel)
			require.Equal(t, generation, af.policyGeneration, "a pass boundary is not a policy installation")
			require.True(t, clock.Now().IsZero())
			require.Zero(t, af.detector.Telemetry().SIPIPPairEntries)
			current, currentIDs := af.CurrentSelection(proof)
			require.True(t, current, "unchanged policy retains original predicate authority")
			require.Equal(t, ids, currentIDs)
			second := matcherSnapshotSIPPacket(t, "alice")
			second.Metadata().Timestamp = time.Unix(-100, 123)
			af.AdvanceObservation(second.Metadata().Timestamp)
			require.Equal(t, second.Metadata().Timestamp, clock.Now())
			matched, secondIDs, secondProof := af.MatchPacketWithSelectionProof(second)
			require.True(t, matched)
			require.Equal(t, ids, secondIDs)
			require.Equal(t, proof, secondProof)
			require.True(t, af.MatchPacket(second), "the configured matching backend remains usable after reset")
			// Withdrawal remains authoritative after further replay resets; a pass
			// cannot manufacture a fresh selecting lifetime for historical proof.
			require.NoError(t, af.UpdateFiltersChecked(nil))
			require.NoError(t, af.ResetCaptureAnalysis())
			current, _ = af.CurrentSelection(proof)
			require.False(t, current)
		})
	}
}

func TestApplicationResetCaptureAnalysisRejectsLiveOrClosedOwners(t *testing.T) {
	af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(nil))
	require.NoError(t, err)
	require.Error(t, af.ResetCaptureAnalysis())
	af.Close()
	require.Error(t, af.ResetCaptureAnalysis())
}

func TestApplicationResetCaptureAnalysisCannotResetBorrowedDetector(t *testing.T) {
	d := detector.NewReplayWithDefaultSignatures()
	t.Cleanup(d.Shutdown)
	af, err := newApplicationFilterWithDetector(nil, d, false)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	at := time.Unix(100, 0)
	d.AdvanceObservation(at)
	require.Error(t, af.ResetCaptureAnalysis())
	require.Equal(t, at, d.ObservationClock().Now(), "borrowed timeline ownership remains with its original owner")
}
