//go:build hunter || all

package forwarding

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

type measuredQueueProvider struct {
	buffer atomic.Pointer[capture.PacketBuffer]
	reads  atomic.Uint64
}

func (p *measuredQueueProvider) GetPacketBuffer() *capture.PacketBuffer {
	p.reads.Add(1)
	return p.buffer.Load()
}

func TestSendBatchQueueAvailabilityUsesSampledOwner(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := &measuredQueueProvider{}
	collector := stats.New()
	collector.IncrementCaptured()
	collector.IncrementMatched()
	var emitted *pipeline.PacketBatch
	m := New(Config{BatchSize: 1, BatchSink: func(batch *pipeline.PacketBatch) error { emitted = batch; return nil }}, collector, provider, ctx, nil)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	publish := func(available bool) {
		t.Helper()
		before := provider.reads.Load()
		heartbeat := collector.ToProto(0)
		_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("observed")})
		require.NoError(t, err)
		m.SendBatch()
		require.Equal(t, before+1, provider.reads.Load(), "presence and gauges come from one owner read")
		require.True(t, emitted.Stats.QueueGaugesAvailableKnown)
		require.True(t, emitted.Stats.BufferUsageAvailableKnown)
		require.Equal(t, available, emitted.Stats.QueueGaugesAvailable)
		require.Equal(t, available, emitted.Stats.BufferUsageAvailable)
		require.Zero(t, emitted.Stats.BufferUsage)
		require.Equal(t, heartbeat.CounterEpoch, emitted.Stats.CounterEpoch)
		require.Equal(t, heartbeat.PacketsCaptured, emitted.Stats.TotalCaptured)
		require.Equal(t, heartbeat.PacketsMatched, emitted.Stats.FilteredMatched)
		wire, err := grpcadapter.ToPacketBatch(emitted)
		require.NoError(t, err)
		require.NotNil(t, wire.Stats.QueueGaugesAvailable)
		require.Equal(t, available, *wire.Stats.QueueGaugesAvailable)
	}
	publish(false)
	buffer := capture.NewPacketBuffer(ctx, 2)
	provider.buffer.Store(buffer)
	publish(true)
	buffer.Close()
	publish(true) // A closed owner still supplies an actual final queue sample.
	provider.buffer.Store(nil)
	publish(false)
}
