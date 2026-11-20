package types

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestTCPDiagnosticSnapshotsPreserveUnknownAndDetachSourceLifetime(t *testing.T) {
	metadata := &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "tcp", CountersSaturated: true}
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 7)
	metadata.ProtoReflect().SetUnknown(unknown)
	hunter := HunterInfo{CounterEpoch: "source", TCPCounters: metadata, TCPOrphanControls: 7}
	got := CloneHunterTelemetrySnapshots([]HunterInfo{hunter})[0]
	view := HunterTCPDiagnostics(got)
	metadata.CounterEpoch = "changed"
	got.TCPCounters.CountersSaturated = false
	got.TCPCounters.ProtoReflect().SetUnknown(nil)
	require.Equal(t, "tcp", view.Counters.CounterEpoch)
	require.True(t, view.Counters.CountersSaturated)
	require.EqualValues(t, 99, view.Counters.Version)
	require.Equal(t, unknown, []byte(view.Counters.ProtoReflect().GetUnknown()))
	require.EqualValues(t, 7, view.OrphanControls)
	require.Equal(t, "source", got.CounterEpoch)
	require.Nil(t, got.CountersSaturated)
	SetHunterTCPDiagnostics(&got, nil)
	require.Nil(t, got.TCPCounters)
	require.Zero(t, got.TCPOrphanControls)
	require.Equal(t, "source", got.CounterEpoch)
}
