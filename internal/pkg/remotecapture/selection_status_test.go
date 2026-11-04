package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestRemoteSelectionStatusIsOptionalDetachedReportedContext(t *testing.T) {
	client := &Client{addr: "processor"}
	report := &management.ConnectedHunter{Status: management.HunterStatus_STATUS_ERROR, Stats: &management.HunterStats{ProcessorSelection: &management.ProcessorSelectionStatus{State: "connected", Reason: "initial policy installed", Candidates: []string{"one"}}}}
	got := client.convertToHunterInfo(report)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, got.Status, "connected transport cannot clear reported producer fault")
	require.Equal(t, "connected", got.ProcessorSelection.State)
	report.Stats.ProcessorSelection.State = "retrying"
	report.Stats.ProcessorSelection.Candidates[0] = "reused"
	require.Equal(t, "connected", got.ProcessorSelection.State)
	require.Equal(t, "one", got.ProcessorSelection.Candidates[0])
	report.Stats.ProcessorSelection = nil
	require.Nil(t, client.convertToHunterInfo(report).ProcessorSelection)
	report.Stats = nil
	require.Nil(t, client.convertToHunterInfo(report).ProcessorSelection)
}
