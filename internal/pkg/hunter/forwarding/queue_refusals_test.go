//go:build hunter || all

package forwarding

import (
	"context"
	"os"
	"path/filepath"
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
			require.Nil(t, collector.ToProto(0).SelectedPacketProducts)
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{BatchSize: 1, DeferAdmission: true, DiskBufferEnabled: tc.disk, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: tc.limit}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			require.NotNil(t, collector.ToProto(0).SelectedPacketProducts)
			require.Zero(t, collector.ToProto(0).GetSelectedPacketProducts())
			for range 3 {
				require.True(t, m.AddPacketToBatch(packet()))
				m.SendBatch()
			}
			require.Len(t, queue, 1)
			heartbeat := collector.ToProto(0)
			require.EqualValues(t, 3, heartbeat.GetSelectedPacketProducts())
			require.Zero(t, heartbeat.GetBestEffortHandedOffPacketProducts())
			require.Zero(t, heartbeat.GetSelectionRevalidationRejectedPacketProducts(), "queue admission failures are not selection revalidation")
			if tc.disk {
				require.Equal(t, tc.want, heartbeat.GetBestEffortDiskCapacityRefusedPacketProducts())
				require.NotNil(t, heartbeat.BestEffortDiskCapacityRefusedPacketProducts)
				require.NotNil(t, heartbeat.BestEffortDiskWriteFailedPacketProducts)
				require.Zero(t, heartbeat.GetBestEffortDiskWriteFailedPacketProducts())
			} else {
				require.Nil(t, heartbeat.BestEffortDiskCapacityRefusedPacketProducts)
				require.Nil(t, heartbeat.BestEffortDiskWriteFailedPacketProducts)
			}
			require.Equal(t, tc.want, heartbeat.GetBatchQueueRefusedPacketProducts())
			require.Equal(t, tc.want, heartbeat.BatchChannelDrops)
			require.Equal(t, tc.want, heartbeat.PacketsDropped, "queue subset is included exactly once")
			if tc.disk && tc.want == 0 {
				require.EqualValues(t, 2, m.GetDiskBufferMetrics().PendingBatches)
				replayed, settled, err := m.readBudgetedDiskBatch()
				require.NoError(t, err)
				require.Zero(t, settled.PacketProducts)
				require.True(t, replayed.Stats.SelectedPacketProductsKnown)
				require.EqualValues(t, 2, replayed.Stats.SelectedPacketProducts)
				releasePayloads(replayed.Packets)
				require.EqualValues(t, 3, collector.ToProto(0).GetSelectedPacketProducts())
			}
			first := <-queue
			require.True(t, first.Stats.SelectedPacketProductsKnown)
			require.EqualValues(t, 1, first.Stats.SelectedPacketProducts)
			require.Equal(t, tc.disk, first.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown)
			require.Zero(t, first.Stats.BestEffortDiskCapacityRefusedPacketProducts)
			require.True(t, first.Stats.BatchQueueRefusedPacketProductsKnown)
			require.Zero(t, first.Stats.BatchQueueRefusedPacketProducts, "published snapshot predates later refusals")
			if !tc.disk || tc.want > 0 {
				require.True(t, m.AddPacketToBatch(packet()))
				m.SendBatch()
				next := <-queue
				require.Equal(t, tc.disk, next.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown)
				require.Equal(t, heartbeat.GetBestEffortDiskCapacityRefusedPacketProducts(), next.Stats.BestEffortDiskCapacityRefusedPacketProducts)
				require.Equal(t, heartbeat.CounterEpoch, next.Stats.CounterEpoch)
				require.True(t, next.Stats.BatchQueueRefusedPacketProductsKnown)
				require.Equal(t, tc.want, next.Stats.BatchQueueRefusedPacketProducts)
				require.Equal(t, heartbeat.BatchChannelDrops, next.Stats.BatchChannelDrops)
				require.Equal(t, heartbeat.PacketsDropped, next.Stats.Dropped)
			}
		})
	}
}

func TestQueueRefusalHeartbeatsObserveBothCountersTogether(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 1, DeferAdmission: true}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	require.True(t, m.AddPacketToBatch(packet()))
	m.SendBatch()
	require.Len(t, queue, 1)

	const attempts = 512
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range attempts {
			m.AddPacketToBatch(packet())
			m.SendBatch()
		}
	}()

	for {
		stats := collector.ToProto(0)
		if stats.GetBatchQueueRefusedPacketProducts() != stats.BatchChannelDrops {
			<-done
			t.Fatalf("heartbeat observed %d queue refusals and %d legacy drops", stats.GetBatchQueueRefusedPacketProducts(), stats.BatchChannelDrops)
		}
		select {
		case <-done:
			stats := collector.ToProto(0)
			require.EqualValues(t, attempts, stats.GetBatchQueueRefusedPacketProducts())
			require.EqualValues(t, attempts, stats.PacketsDropped)
			return
		default:
		}
	}
}

type readOnlyQueueRefusals struct {
	flowStats
	refused uint64
}

func (s *readOnlyQueueRefusals) GetBatchQueueRefusedPacketProducts() uint64 { return s.refused }

type splitQueueRefusals struct{ readOnlyQueueRefusals }

func (s *splitQueueRefusals) IncrementBatchQueueRefusedPacketProducts(count uint64) {
	s.refused += count
}

func TestQueueRefusalLegacyCollectorAvailability(t *testing.T) {
	for _, tc := range []struct {
		name      string
		collector StatsCollector
		known     bool
	}{
		{name: "read only", collector: &readOnlyQueueRefusals{refused: 9}},
		{name: "split recorder", collector: &splitQueueRefusals{}, known: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{BatchSize: 1, DeferAdmission: true}, tc.collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			for range 2 {
				require.True(t, m.AddPacketToBatch(packet()))
				m.SendBatch()
			}
			<-queue
			require.True(t, m.AddPacketToBatch(packet()))
			m.SendBatch()
			batch := <-queue
			require.EqualValues(t, 1, batch.Stats.BatchChannelDrops)
			require.Equal(t, tc.known, batch.Stats.BatchQueueRefusedPacketProductsKnown)
			if tc.known {
				require.EqualValues(t, 1, batch.Stats.BatchQueueRefusedPacketProducts)
			}
		})
	}
}

func TestOverflowDiskWriteFaultCountsRefusedProductsOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	require.Nil(t, collector.ToProto(0).BestEffortDiskWriteFailedPacketProducts)
	dir := t.TempDir()
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 2, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: dir, DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	addBatch := func() {
		require.False(t, m.AddPacketToBatch(packet()))
		require.True(t, m.AddPacketToBatch(packet()))
		m.SendBatch()
	}
	addBatch()
	require.Len(t, queue, 1)
	// Cause the real exclusive create to fail after construction, before the
	// buffer admits bytes. This works even if the test runs as root.
	collision := filepath.Join(dir, "batch-0000000000.pb")
	require.NoError(t, os.WriteFile(collision, nil, 0600))
	addBatch()
	heartbeat := collector.ToProto(0)
	require.NotNil(t, heartbeat.BestEffortDiskWriteFailedPacketProducts)
	require.EqualValues(t, 2, heartbeat.GetBestEffortDiskWriteFailedPacketProducts())
	require.Zero(t, heartbeat.GetBestEffortDiskCapacityRefusedPacketProducts())
	require.EqualValues(t, 2, heartbeat.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 2, heartbeat.BatchChannelDrops)
	require.EqualValues(t, 2, heartbeat.PacketsDropped)
	require.Zero(t, m.GetDiskBufferMetrics().PendingBatches)
	require.Zero(t, m.GetDiskBufferMetrics().TotalDropped)
	require.NoError(t, os.Remove(collision))
	addBatch()
	require.EqualValues(t, 1, m.GetDiskBufferMetrics().PendingBatches)
	first := <-queue
	require.True(t, first.Stats.BestEffortDiskWriteFailedPacketProductsKnown)
	require.Zero(t, first.Stats.BestEffortDiskWriteFailedPacketProducts)
	require.Equal(t, first.Stats.CounterEpoch, heartbeat.CounterEpoch)
	releasePayloads(first.Packets)
	replayed, settlement, err := m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.Zero(t, settlement)
	require.True(t, replayed.Stats.BestEffortDiskWriteFailedPacketProductsKnown)
	require.EqualValues(t, 2, replayed.Stats.BestEffortDiskWriteFailedPacketProducts)
	releasePayloads(replayed.Packets)
	require.EqualValues(t, 2, collector.ToProto(0).GetBestEffortDiskWriteFailedPacketProducts())
}

func TestOverflowCapacityRefusalCountsProductsWithinOneBatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 2, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	addBatch := func() {
		require.False(t, m.AddPacketToBatch(packet()))
		require.True(t, m.AddPacketToBatch(packet()))
		m.SendBatch()
	}
	addBatch()
	addBatch()
	before := <-queue
	require.True(t, before.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown)
	require.Zero(t, before.Stats.BestEffortDiskCapacityRefusedPacketProducts)
	releasePayloads(before.Packets)
	status := collector.ToProto(0)
	require.EqualValues(t, 1, m.GetDiskBufferMetrics().TotalDropped)
	require.EqualValues(t, 2, status.GetBestEffortDiskCapacityRefusedPacketProducts())
	require.EqualValues(t, 2, status.GetBatchQueueRefusedPacketProducts())
	require.EqualValues(t, 2, status.BatchChannelDrops)
	require.EqualValues(t, 2, status.PacketsDropped)
	require.Zero(t, status.GetBestEffortDiskWriteFailedPacketProducts())
	addBatch()
	after := <-queue
	require.Equal(t, status.CounterEpoch, after.Stats.CounterEpoch)
	require.True(t, after.Stats.BestEffortDiskCapacityRefusedPacketProductsKnown)
	require.EqualValues(t, 2, after.Stats.BestEffortDiskCapacityRefusedPacketProducts)
	releasePayloads(after.Packets)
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
	require.Zero(t, collector.ToProto(0).GetBestEffortDiskWriteFailedPacketProducts())
	require.Zero(t, collector.ToProto(0).GetBestEffortDiskCapacityRefusedPacketProducts())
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
