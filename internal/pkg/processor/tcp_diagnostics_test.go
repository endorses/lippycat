//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"math"
	"path/filepath"
	"testing"
)

func TestTCPDiagnosticsActualHeartbeatStatusTopologyNativeAndJSON(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "tcp-diagnostics", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, _, err = p.hunterManager.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
	t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
	p.SetPacketSource(local)
	owner := local.EnsureTCPDiagnostics()
	owner.Add(tcpsipcount.OrphanControls, math.MaxUint64)
	exact := p.SynthesizeVirtualHunter().Stats
	require.False(t, exact.TcpCounters.CountersSaturated)
	owner.Add(tcpsipcount.OrphanControls, 1)
	for kind := tcpsipcount.EstablishedIdleRetentions; kind <= tcpsipcount.ReplacementDroppedBytes; kind++ {
		owner.Add(kind, 1)
	}
	native := p.SynthesizeVirtualHunter().Stats
	require.NotEqual(t, native.CounterEpoch, native.TcpCounters.CounterEpoch)
	require.True(t, native.TcpCounters.CountersSaturated)
	require.False(t, native.GetCountersSaturated())
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, native)
	check := func(want *management.HunterStats) {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
		require.NoError(t, err)
		for _, hunters := range [][]*management.ConnectedHunter{response.Hunters, topology.Processor.Hunters} {
			var edge *management.HunterStats
			for _, h := range hunters {
				if h.HunterId == "edge" {
					edge = h.Stats
				}
			}
			require.NotNil(t, edge)
			require.True(t, proto.Equal(want.TcpCounters, edge.TcpCounters))
			require.Equal(t, want.TcpOrphanControls, edge.TcpOrphanControls)
			require.Equal(t, want.TcpEstablishedIdleRetentions, edge.TcpEstablishedIdleRetentions)
			require.Equal(t, want.TcpPreRearmDiscardedChunks, edge.TcpPreRearmDiscardedChunks)
			require.Equal(t, want.TcpRearmRejectedChunks, edge.TcpRearmRejectedChunks)
			require.Equal(t, want.TcpRearmKeepaliveChunks, edge.TcpRearmKeepaliveChunks)
			require.Equal(t, want.TcpAcceptRejectedControls, edge.TcpAcceptRejectedControls)
			require.Equal(t, want.TcpReplacementDroppedBytes, edge.TcpReplacementDroppedBytes)
			require.False(t, edge.GetCountersSaturated())
			encoded, err := statusclient.HuntersToJSON(hunters, false)
			require.NoError(t, err)
			var decoded []struct {
				HunterID string `json:"hunter_id"`
				Stats    struct {
					TCP    *management.DiagnosticCounterMetadata `json:"tcp_counters"`
					Orphan uint64                                `json:"tcp_orphan_controls"`
				} `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			for _, h := range decoded {
				if h.HunterID == "edge" {
					require.True(t, proto.Equal(want.TcpCounters, h.Stats.TCP))
					require.Equal(t, want.TcpOrphanControls, h.Stats.Orphan)
				}
			}
		}
	}
	check(native)
	native.TcpCounters.CounterEpoch = "caller-mutated"
	stable := p.SynthesizeVirtualHunter().Stats
	check(stable)
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	check(stable)
	p.hunterManager.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{})
	check(&management.HunterStats{})
}
