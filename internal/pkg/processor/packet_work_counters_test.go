//go:build processor || tap || all

package processor

import (
	"context"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

func TestPacketWorkCounterBoundaryAndDetachedLifetime(t *testing.T) {
	p := &Processor{}
	require.Nil(t, p.packetWorkSnapshot(), "legacy test processors do not invent a lifetime")
	p.packetWork = newPacketWorkCounters(&p.packetsReceived, &p.packetsForwarded)
	initial := p.packetWorkSnapshot()
	require.NotEmpty(t, initial.CounterEpoch)
	require.EqualValues(t, 1, initial.Version)
	p.recordProcessedPacketProducts(math.MaxUint64)
	p.recordUpstreamPacketHandoff(math.MaxUint64)
	exact := p.packetWorkSnapshot()
	require.False(t, exact.ProcessedSaturated)
	require.False(t, exact.UpstreamHandedOffSaturated)
	p.recordProcessedPacketProducts(1)
	processedOverflow := p.packetWorkSnapshot()
	require.True(t, processedOverflow.ProcessedSaturated)
	require.False(t, processedOverflow.UpstreamHandedOffSaturated)
	p.recordUpstreamPacketHandoff(1)
	p.recordProcessedPacketProducts(0)
	p.recordUpstreamPacketHandoff(0)
	snapshot := p.packetWorkSnapshot()
	require.Equal(t, uint64(math.MaxUint64), snapshot.ProcessedPacketProducts)
	require.Equal(t, uint64(math.MaxUint64), snapshot.UpstreamHandedOffPacketProducts)
	require.True(t, snapshot.ProcessedSaturated)
	require.True(t, snapshot.UpstreamHandedOffSaturated)
	require.Equal(t, initial.CounterEpoch, snapshot.CounterEpoch)
	snapshot.CounterEpoch, snapshot.ProcessedPacketProducts = "mutated", 0
	require.Equal(t, exact.CounterEpoch, p.packetWorkSnapshot().CounterEpoch)
	require.Equal(t, uint64(math.MaxUint64), p.packetWorkSnapshot().ProcessedPacketProducts)
	other := &Processor{}
	other.packetWork = newPacketWorkCounters(&other.packetsReceived, &other.packetsForwarded)
	require.NotEqual(t, initial.CounterEpoch, other.packetWorkSnapshot().CounterEpoch)
	legacy := &Processor{}
	legacy.recordProcessedPacketProducts(math.MaxUint64)
	legacy.recordProcessedPacketProducts(1)
	legacy.recordUpstreamPacketHandoff(math.MaxUint64)
	legacy.recordUpstreamPacketHandoff(1)
	require.Equal(t, uint64(math.MaxUint64), legacy.packetsReceived.Load())
	require.Equal(t, uint64(math.MaxUint64), legacy.packetsForwarded.Load())
	require.Nil(t, legacy.packetWorkSnapshot())
}

func TestPacketWorkConcurrentSnapshotBarrier(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "work-concurrent", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.recordProcessedPacketProducts(math.MaxUint64 - 10)
	p.recordUpstreamPacketHandoff(math.MaxUint64 - 10)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				p.recordProcessedPacketProducts(1)
				p.recordUpstreamPacketHandoff(1)
			}
		})
	}
	for range 1000 {
		s := p.statsCollector.GetProto()
		work := s.PacketWorkCounters
		require.NotNil(t, work)
		require.Equal(t, work.ProcessedPacketProducts, s.TotalPacketsReceived)
		require.Equal(t, work.UpstreamHandedOffPacketProducts, s.TotalPacketsForwarded)
		if work.ProcessedSaturated {
			require.Equal(t, uint64(math.MaxUint64), work.ProcessedPacketProducts)
		}
		if work.UpstreamHandedOffSaturated {
			require.Equal(t, uint64(math.MaxUint64), work.UpstreamHandedOffPacketProducts)
		}
	}
	wg.Wait()
	require.True(t, p.GetStats().PacketWorkCounters.ProcessedSaturated)
	require.True(t, p.GetStats().PacketWorkCounters.UpstreamHandedOffSaturated)
}

func TestPacketWorkCountsActualProcessingIncludingLocalReplay(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "work-processing", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	epoch := p.GetStats().PacketWorkCounters.CounterEpoch
	for _, historical := range []bool{false, true} {
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "not-registered", Sequence: 1,
			Packets: []*data.CapturedPacket{{Data: make([]byte, 14), CaptureLength: 14, OriginalLength: 14}}})
		require.NoError(t, err)
		batch.HistoricalReplay = historical
		require.NoError(t, p.processBatchChecked(batch))
	}
	s := p.GetStats()
	require.EqualValues(t, 2, s.PacketWorkCounters.ProcessedPacketProducts)
	require.Equal(t, s.TotalPacketsReceived, s.PacketWorkCounters.ProcessedPacketProducts)
	require.Zero(t, s.PacketWorkCounters.UpstreamHandedOffPacketProducts)
	require.Equal(t, epoch, s.PacketWorkCounters.CounterEpoch)
	require.Empty(t, p.hunterManager.GetAll(""), "processing and replay never fabricate network receipt ownership")
}

func TestPacketWorkActualNativeFiniteSource(t *testing.T) {
	input := processorFinitePCAP(t, false)
	p, err := newTestProcessor(t, Config{ProcessorID: "work-tap", ListenAddr: "127.0.0.1:0", WriteFile: filepath.Join(t.TempDir(), "output.pcap")})
	require.NoError(t, err)
	initial := p.GetStats().PacketWorkCounters
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "work-tap", OfflineFiles: []string{input}, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	p.SetPacketSource(local)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.Start(ctx))
	s := p.GetStats()
	require.EqualValues(t, 3, s.PacketWorkCounters.ProcessedPacketProducts)
	require.Equal(t, s.TotalPacketsReceived, s.PacketWorkCounters.ProcessedPacketProducts)
	require.Equal(t, initial.CounterEpoch, s.PacketWorkCounters.CounterEpoch)
	require.Zero(t, initial.ProcessedPacketProducts, "earlier status is detached")
}
