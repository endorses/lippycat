package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestRemoteAdmissionDiagnosticsDetachAndClear(t *testing.T) {
	wire := &management.ConnectedHunter{Stats: &management.HunterStats{MediaRules: &management.MediaRuleStatus{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "rules"}}, LearnedRules: &management.LearnedRuleStatus{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "rules"}}, RtpEbpf: &management.MediaAdmissionStatus{MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}}}}
	got := (&Client{}).convertToHunterInfo(wire)
	cloned := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{got})[0]
	wire.Stats.MediaRules.DiagnosticCounters.CounterEpoch = "changed"
	got.MediaAdmission.MetadataCounters.CounterEpoch = "changed"
	require.Equal(t, "rules", cloned.MediaRules.DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 99, cloned.MediaRules.DiagnosticCounters.Version)
	require.Equal(t, "rules", cloned.LearnedRules.DiagnosticCounters.CounterEpoch)
	require.Equal(t, "metadata", cloned.MediaAdmission.MetadataCounters.CounterEpoch)
	wire.Stats = &management.HunterStats{}
	got = (&Client{}).convertToHunterInfo(wire)
	require.Nil(t, got.MediaRules)
	require.Nil(t, got.LearnedRules)
	require.Nil(t, got.MediaAdmission)
}
