//go:build hunter || all

package forwarding

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

func TestRetiredForwarderPreservesStageForNextLiveRouteHeartbeatAndBatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	collector := stats.New()
	first := New(Config{BatchSize: 4}, collector, nil, ctx, nil)
	released := 0
	for range 2 {
		full, err := first.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("selected"), ReleaseCaptureSelection: func() { released++ }})
		require.NoError(t, err)
		require.False(t, full)
	}
	require.NoError(t, first.Close())
	require.NoError(t, first.Close(), "repeated retirement must not recount discarded products")
	require.Equal(t, 2, released)
	require.NoError(t, ctx.Err(), "route retirement does not end the hunter lifetime")
	heartbeat := collector.ToProto(0)
	require.EqualValues(t, 2, heartbeat.GetRetirementDiscards())
	require.EqualValues(t, 2, heartbeat.PacketsDropped)
	require.Zero(t, heartbeat.BatchChannelDrops)
	var emitted *pipeline.PacketBatch
	next := New(Config{BatchSize: 1, BatchSink: func(batch *pipeline.PacketBatch) error { emitted = batch; return nil }}, collector, nil, ctx, nil)
	t.Cleanup(func() { require.NoError(t, next.Close()) })
	full, err := next.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("next product")})
	require.NoError(t, err)
	require.True(t, full)
	next.SendBatch()
	require.NotNil(t, emitted)
	require.True(t, emitted.Stats.RetirementDiscardsKnown)
	require.EqualValues(t, 2, emitted.Stats.RetirementDiscards)
	require.EqualValues(t, 2, emitted.Stats.Dropped)
	require.Zero(t, emitted.Stats.BatchChannelDrops)
	wire, err := grpcadapter.ToPacketBatch(emitted)
	require.NoError(t, err)
	require.NotNil(t, wire.Stats.RetirementDiscards)
	require.EqualValues(t, 2, wire.Stats.GetRetirementDiscards())
	require.Equal(t, uint64(2), collector.GetDropped(), "snapshots and later route publication do not increment losses")
}
