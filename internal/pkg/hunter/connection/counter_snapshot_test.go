//go:build hunter || all

package connection

import (
	"context"
	"math"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

type counterCaptureProvider struct {
	active atomic.Pointer[capture.PacketBuffer]
}

func (p *counterCaptureProvider) GetPacketBuffer() *capture.PacketBuffer { return p.active.Load() }

func TestRouteAndBufferReplacementShareHeartbeatBatchLifetimeAndSaturation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	newBuffer := func() *capture.PacketBuffer {
		b, err := capture.NewPacketBufferWithConfig(ctx, capture.PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
		require.NoError(t, err)
		t.Cleanup(b.Close)
		for b.Snapshot().RegularDropped == 0 {
			b.Send(capture.PacketInfo{})
		}
		return b
	}
	first, second := newBuffer(), newBuffer()
	provider := &counterCaptureProvider{}
	provider.active.Store(first)
	collector := stats.New()
	collector.IncrementCaptureQueueRetiredPacketProducts(2)
	collector.IncrementCaptured()
	collector.IncrementMatched()
	collector.IncrementForwarded(1)
	collector.IncrementDropped(math.MaxUint64 - 2)
	collector.IncrementRetirementDiscards(4)
	manager := &Manager{ctx: ctx, statsCollector: collector, captureManager: provider, filterManager: &mockFilterManager{}}
	epoch := collector.ToProto(0).CounterEpoch
	publish := func() {
		t.Helper()
		heartbeat := manager.heartbeatReport(heartbeatOwner{hunterID: "edge"}, 1).Stats
		var emitted *pipeline.PacketBatch
		route := forwarding.New(forwarding.Config{BatchSize: 1, BatchSink: func(b *pipeline.PacketBatch) error { emitted = b; return nil }}, collector, provider, ctx, nil)
		full, err := route.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("observed")})
		require.NoError(t, err)
		require.True(t, full)
		route.SendBatch()
		require.NoError(t, route.Close())
		require.NotNil(t, emitted)
		wire, err := grpcadapter.ToPacketBatch(emitted)
		require.NoError(t, err)
		restored, err := grpcadapter.FromPacketBatch(wire)
		require.NoError(t, err)
		require.Equal(t, epoch, heartbeat.CounterEpoch)
		require.Equal(t, heartbeat.CounterEpoch, restored.Stats.CounterEpoch)
		require.NotNil(t, heartbeat.CountersSaturated)
		require.NotNil(t, wire.Stats.CountersSaturated)
		require.True(t, heartbeat.GetCountersSaturated())
		require.True(t, restored.Stats.CountersSaturatedKnown)
		require.True(t, restored.Stats.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), heartbeat.PacketsDropped)
		require.Equal(t, heartbeat.PacketsDropped, restored.Stats.Dropped)
		require.Equal(t, heartbeat.PacketsCaptured, restored.Stats.TotalCaptured)
		require.Equal(t, heartbeat.PacketsMatched, restored.Stats.FilteredMatched)
		require.Equal(t, heartbeat.CaptureBufferRegularDrops, restored.Stats.CaptureBufferRegularDrops)
		require.Equal(t, heartbeat.GetRetirementDiscards(), restored.Stats.RetirementDiscards)
		require.True(t, restored.Stats.CaptureQueueRetiredPacketProductsKnown)
		require.Equal(t, heartbeat.GetCaptureQueueRetiredPacketProducts(), restored.Stats.CaptureQueueRetiredPacketProducts)
		require.GreaterOrEqual(t, heartbeat.GetCaptureQueueRetiredPacketProducts(), uint64(2))
	}
	publish()
	for first.Snapshot().RegularDropped < 2 {
		first.Send(capture.PacketInfo{})
	}
	first.Close()
	provider.active.Store(second)
	publish()
	require.EqualValues(t, 3, collector.ToProto(0).CaptureBufferRegularDrops)
	second.Close()
	provider.active.Store(nil)
	publish()
	require.EqualValues(t, 3, collector.ToProto(0).CaptureBufferRegularDrops)
}
