package source

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/stretchr/testify/require"
)

func TestLocalTCPDiagnosticsRuntimeLifetimeAndQualification(t *testing.T) {
	source := NewLocalSource(DefaultLocalSourceConfig())
	require.Nil(t, source.Stats().TCPCounters, "read must not create diagnostic lifetime")
	owner := source.EnsureTCPDiagnostics()
	require.Same(t, owner, source.EnsureTCPDiagnostics())
	empty := source.Stats()
	require.NotEmpty(t, empty.TCPCounters.CounterEpoch)
	require.False(t, empty.TCPCounters.CountersSaturated)
	epoch := empty.CounterEpoch
	owner.Add(tcpsipcount.OrphanControls, math.MaxUint64)
	exact := source.Stats()
	require.Equal(t, uint64(math.MaxUint64), exact.TCPOrphanControls)
	require.False(t, exact.TCPCounters.CountersSaturated)
	owner.Add(tcpsipcount.OrphanControls, 1)
	owner.Add(tcpsipcount.AcceptRejectedControls, 9)
	overflow := source.Stats()
	require.True(t, overflow.TCPCounters.CountersSaturated)
	require.False(t, overflow.CountersSaturated)
	require.Equal(t, epoch, overflow.CounterEpoch)
	require.Zero(t, overflow.PacketsDropped)
	require.EqualValues(t, 9, overflow.TCPAcceptRejectedControls)
	overflow.TCPCounters.CounterEpoch = "modified"
	require.Equal(t, empty.TCPCounters.CounterEpoch, source.Stats().TCPCounters.CounterEpoch)
	second := NewLocalSource(DefaultLocalSourceConfig())
	require.NotEqual(t, owner.Snapshot().CounterEpoch, second.EnsureTCPDiagnostics().Snapshot().CounterEpoch)
	source.SetTCPStreamTelemetryProvider(nil)
	require.Nil(t, source.Stats().TCPCounters)
}
