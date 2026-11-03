//go:build tui || all

package store

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHunterStoreDetachesDetectorSnapshotsOnUpdateAndRead(t *testing.T) {
	cm := NewConnectionManager()
	input := []components.HunterInfo{{ID: "missing"}, {ID: "edge", Detector: &management.DetectorTelemetry{FlowEntries: 7}}}
	cm.UpdateHunters("owner", input)
	input[1].Detector.FlowEntries = 99
	got := cm.GetHunters("owner")
	require.Nil(t, got[0].Detector)
	require.EqualValues(t, 7, got[1].Detector.FlowEntries)
	got[1].Detector.FlowEntries = 88
	all := cm.GetAllHunters()
	require.EqualValues(t, 7, all["owner"][1].Detector.FlowEntries)
	all["owner"][1].Detector.FlowEntries = 77
	require.EqualValues(t, 7, cm.GetHunters("owner")[1].Detector.FlowEntries)
}
