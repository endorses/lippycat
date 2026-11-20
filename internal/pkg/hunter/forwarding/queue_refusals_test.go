//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestActualQueueRefusalsDistinguishSuccessfulSpill(t *testing.T) {
	for _, tc := range []struct {
		name  string
		disk  bool
		limit uint64
		want  uint64
	}{
		{name: "memory full without disk", want: 2},
		{name: "memory and disk full", disk: true, limit: 1, want: 2},
		{name: "successful overflow", disk: true, limit: 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := hunterstats.New()
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{BatchSize: 1, DeferAdmission: true, DiskBufferEnabled: tc.disk, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: tc.limit}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			for range 3 {
				require.True(t, m.AddPacketToBatch(packet()))
				m.SendBatch()
			}
			require.Len(t, queue, 1)
			heartbeat := collector.ToProto(0)
			require.Zero(t, heartbeat.GetSelectionRevalidationRejectedPacketProducts(), "queue admission failures are not selection revalidation")
			require.Equal(t, tc.want, heartbeat.GetBatchQueueRefusedPacketProducts())
			require.Equal(t, tc.want, heartbeat.BatchChannelDrops)
			require.Equal(t, tc.want, heartbeat.PacketsDropped, "queue subset is included exactly once")
			if tc.disk && tc.want == 0 {
				require.EqualValues(t, 2, m.GetDiskBufferMetrics().PendingBatches)
			}
			first := <-queue
			require.True(t, first.Stats.BatchQueueRefusedPacketProductsKnown)
			require.Zero(t, first.Stats.BatchQueueRefusedPacketProducts, "published snapshot predates later refusals")
			if !tc.disk || tc.want > 0 {
				require.True(t, m.AddPacketToBatch(packet()))
				m.SendBatch()
				next := <-queue
				require.True(t, next.Stats.BatchQueueRefusedPacketProductsKnown)
				require.Equal(t, tc.want, next.Stats.BatchQueueRefusedPacketProducts)
			}
		})
	}
}

func TestOverflowEncodingRefusalCountsPacketProducts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	m := New(Config{DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, nil)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	// This is the actual overflow encoder boundary; no queued work is sent.
	m.overflowMu.Lock()
	m.writeBatchToDisk(&pipeline.PacketBatch{CreatedAt: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), Packets: []*pipeline.PacketEnvelope{packet(), packet()}})
	m.overflowMu.Unlock()
	require.EqualValues(t, 2, collector.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 2, collector.GetDropped())
	require.Zero(t, m.GetDiskBufferMetrics().PendingBatches)
	require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
}

func TestNonQueueFailureAndRetirementDoNotCountQueueRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	m := New(Config{BatchSize: 4, DeferAdmission: true}, collector, nil, ctx, nil)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	require.True(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet()}})) // Missing stream.
	require.False(t, m.AddPacketToBatch(packet()))
	require.NoError(t, m.Close())
	require.EqualValues(t, 2, collector.GetDropped())
	require.EqualValues(t, 1, collector.GetRetirementDiscards())
	require.Zero(t, collector.GetBatchQueueRefusedPacketProducts())
	require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
}
