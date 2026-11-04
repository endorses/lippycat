//go:build hunter || all

package stats

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRetirementDiscardsPreserveCompatibilityWithoutBatchChannelAlias(t *testing.T) {
	collector := New()
	initial := collector.ToProto(0)
	require.NotNil(t, initial.RetirementDiscards)
	require.Zero(t, initial.GetRetirementDiscards())
	collector.IncrementDropped(3)
	collector.IncrementRetirementDiscards(2)
	batch, retirement := collector.GetDropCounts()
	require.EqualValues(t, 3, batch)
	require.EqualValues(t, 2, retirement)
	require.EqualValues(t, 5, collector.GetDropped())
	_, _, _, dropped, _ := collector.GetAll()
	require.EqualValues(t, 5, dropped)
	for range 2 {
		snapshot := collector.ToProto(0)
		require.EqualValues(t, 5, snapshot.PacketsDropped)
		require.EqualValues(t, 3, snapshot.BatchChannelDrops)
		require.EqualValues(t, 2, snapshot.GetRetirementDiscards())
	}
	require.Zero(t, initial.GetRetirementDiscards(), "previous snapshots remain detached")
	require.Zero(t, collector.GetCaptured())
	require.Zero(t, collector.GetMatched())
	require.Zero(t, collector.GetForwarded())
}
