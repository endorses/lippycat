//go:build hunter || all

package stats

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/stretchr/testify/require"
)

func TestTCPDiagnosticsScopedProviderQualification(t *testing.T) {
	collector := New()
	sourceEpoch := collector.CounterSnapshot().Epoch
	require.Nil(t, collector.ToProto(0).TcpCounters, "reading must not allocate an owner")
	owner := collector.EnsureTCPDiagnostics()
	require.Same(t, owner, collector.EnsureTCPDiagnostics())
	empty := collector.ToProto(0)
	require.NotEmpty(t, empty.TcpCounters.CounterEpoch)
	require.EqualValues(t, 1, empty.TcpCounters.Version)
	require.Zero(t, empty.TcpOrphanControls)
	require.False(t, empty.TcpCounters.CountersSaturated)
	owner.Add(tcpsipcount.OrphanControls, math.MaxUint64)
	exact := collector.ToProto(0)
	require.Equal(t, uint64(math.MaxUint64), exact.TcpOrphanControls)
	require.False(t, exact.TcpCounters.CountersSaturated)
	owner.Add(tcpsipcount.OrphanControls, 1)
	owner.Add(tcpsipcount.ReplacementDroppedBytes, 17)
	overflow := collector.ToProto(0)
	require.True(t, overflow.TcpCounters.CountersSaturated)
	require.False(t, overflow.GetCountersSaturated(), "TCP diagnostics must not mark source saturation")
	require.Equal(t, sourceEpoch, overflow.CounterEpoch)
	require.Zero(t, overflow.PacketsDropped)
	require.EqualValues(t, 17, overflow.TcpReplacementDroppedBytes)
	overflow.TcpCounters.CounterEpoch = "modified"
	require.Equal(t, empty.TcpCounters.CounterEpoch, collector.ToProto(0).TcpCounters.CounterEpoch)
	other := New()
	require.NotEqual(t, owner.Snapshot().CounterEpoch, other.EnsureTCPDiagnostics().Snapshot().CounterEpoch)
	collector.SetTCPDiagnosticsProvider(nil)
	require.Nil(t, collector.ToProto(0).TcpCounters)
	require.Zero(t, collector.ToProto(0).TcpOrphanControls)
}

func TestTCPDiagnosticsOneSnapshotPerPublication(t *testing.T) {
	collector := New()
	calls := 0
	collector.SetTCPDiagnosticsProvider(func() tcpsipcount.Snapshot {
		calls++
		return tcpsipcount.Snapshot{CounterEpoch: "scoped", CountersSaturated: true, EstablishedIdleRetentions: 1, PreRearmDiscardedChunks: 2, RearmRejectedChunks: 3, RearmKeepaliveChunks: 4, OrphanControls: 5, AcceptRejectedControls: 6, ReplacementDroppedBytes: 7}
	})
	snapshot := collector.ToProto(0)
	require.Equal(t, 1, calls)
	require.Equal(t, "scoped", snapshot.TcpCounters.CounterEpoch)
	require.True(t, snapshot.TcpCounters.CountersSaturated)
	require.Equal(t, []uint64{1, 2, 3, 4, 5, 6, 7}, []uint64{snapshot.TcpEstablishedIdleRetentions, snapshot.TcpPreRearmDiscardedChunks, snapshot.TcpRearmRejectedChunks, snapshot.TcpRearmKeepaliveChunks, snapshot.TcpOrphanControls, snapshot.TcpAcceptRejectedControls, snapshot.TcpReplacementDroppedBytes})
	require.False(t, snapshot.GetCountersSaturated())
}
