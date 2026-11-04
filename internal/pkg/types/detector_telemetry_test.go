package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestCloneHunterTelemetrySnapshotsOwnsOptionalMessages(t *testing.T) {
	require.Nil(t, CloneDetectorTelemetry(nil))
	source := []HunterInfo{{ID: "missing"}, {ID: "edge", Detector: &management.DetectorTelemetry{FlowEntries: 7, SipIpPairPressureEpisodes: proto.Uint64(9)}}}
	snapshot := CloneHunterTelemetrySnapshots(source)
	require.Nil(t, snapshot[0].Detector)
	require.True(t, proto.Equal(source[1].Detector, snapshot[1].Detector))
	source[1].Detector.FlowEntries = 99
	source[1].ID = "reused"
	require.Equal(t, "edge", snapshot[1].ID)
	require.EqualValues(t, 7, snapshot[1].Detector.FlowEntries)
	*snapshot[1].Detector.SipIpPairPressureEpisodes = 11
	require.EqualValues(t, 9, source[1].Detector.GetSipIpPairPressureEpisodes())
}

func TestCloneHunterTelemetryOwnsSelectionCandidatesAndAvailability(t *testing.T) {
	require.Nil(t, CloneProcessorSelection(nil))
	source := []HunterInfo{{ID: "legacy"}, {ID: "edge", ProcessorSelection: &management.ProcessorSelectionStatus{State: "retrying", Reason: "cooldown", Candidates: []string{"first", "second"}}}}
	snapshot := CloneHunterTelemetrySnapshots(source)
	require.Nil(t, snapshot[0].ProcessorSelection)
	require.True(t, proto.Equal(source[1].ProcessorSelection, snapshot[1].ProcessorSelection))
	source[1].ProcessorSelection.State = "connected"
	source[1].ProcessorSelection.Candidates[0] = "reused"
	require.Equal(t, "retrying", snapshot[1].ProcessorSelection.State)
	require.Equal(t, "first", snapshot[1].ProcessorSelection.Candidates[0])
	snapshot[1].ProcessorSelection.Reason = "modified"
	require.Equal(t, "cooldown", source[1].ProcessorSelection.Reason)
}
