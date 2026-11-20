package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestRemoteTCPDiagnosticMetadataAndSevenCompatibilityScalars(t *testing.T) {
	metadata := &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "tcp", CountersSaturated: true}
	wire := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "source", TcpCounters: metadata,
		TcpEstablishedIdleRetentions: 1, TcpPreRearmDiscardedChunks: 2, TcpRearmRejectedChunks: 3,
		TcpRearmKeepaliveChunks: 4, TcpOrphanControls: 5, TcpAcceptRejectedControls: 6, TcpReplacementDroppedBytes: 7}}
	got := (&Client{}).convertToHunterInfo(wire)
	metadata.CounterEpoch = "changed"
	d := types.HunterTCPDiagnostics(got)
	require.Equal(t, "tcp", d.Counters.CounterEpoch)
	require.EqualValues(t, 99, d.Counters.Version)
	require.True(t, d.Counters.CountersSaturated)
	require.Equal(t, []uint64{1, 2, 3, 4, 5, 6, 7}, []uint64{d.EstablishedIdleRetentions, d.PreRearmDiscardedChunks, d.RearmRejectedChunks, d.RearmKeepaliveChunks, d.OrphanControls, d.AcceptRejectedControls, d.ReplacementDroppedBytes})
	require.Equal(t, "source", got.CounterEpoch)
	require.Nil(t, got.CountersSaturated)
	wire.Stats.TcpCounters = nil
	legacy := (&Client{}).convertToHunterInfo(wire)
	require.Nil(t, legacy.TCPCounters)
	require.EqualValues(t, 7, legacy.TCPReplacementDroppedBytes)
	wire.Stats = nil
	require.Nil(t, (&Client{}).convertToHunterInfo(wire).TCPCounters)
}
