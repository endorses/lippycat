package source

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func nativeCounterSource(t *testing.T) *LocalSource {
	t.Helper()
	s := NewLocalSource(LocalSourceConfig{BatchSize: 1, BatchBuffer: 2})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	return s
}

func nativeOverflowBuffer(t *testing.T) *capture.PacketBuffer {
	t.Helper()
	b, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(b.Close)
	for range 16 {
		if !b.Send(buildUDPPacket(t, 12345, "not sip")) {
			break
		}
	}
	require.EqualValues(t, 1, b.Snapshot().RegularDropped)
	return b
}

func TestNativeCounterEpochCanonicalStatusBatchAndForeignAbsence(t *testing.T) {
	s := nativeCounterSource(t)
	s.stats.AddCaptured()
	s.stats.AddCaptured()
	s.stats.AddDropped(3)
	s.stats.addShutdownDiscards(2)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("packet")}, nil, nil, nil)
	batch := <-s.Batches()
	st := s.Stats()
	require.True(t, st.SelectedPacketProductsKnown)
	require.EqualValues(t, 1, st.SelectedPacketProducts)
	require.Equal(t, st.SelectedPacketProducts, batch.Stats.GetSelectedPacketProducts())
	require.NotEmpty(t, st.CounterEpoch)
	require.True(t, st.CountersSaturatedKnown)
	require.False(t, st.CountersSaturated)
	require.Equal(t, st.CounterEpoch, batch.Stats.CounterEpoch)
	require.NotNil(t, batch.Stats.CountersSaturated)
	require.False(t, batch.Stats.GetCountersSaturated())
	require.Equal(t, st.PacketsCaptured, batch.Stats.TotalCaptured)
	require.Equal(t, st.PacketsForwarded, batch.Stats.FilteredMatched)
	require.Equal(t, st.PacketsDropped, batch.Stats.Dropped)
	require.Equal(t, st.BatchChannelDrops, batch.Stats.BatchChannelDrops)
	require.Equal(t, st.RetirementDiscards, batch.Stats.GetRetirementDiscards())
	require.EqualValues(t, 2, st.PacketsCaptured)
	require.EqualValues(t, 1, st.PacketsForwarded)
	require.EqualValues(t, len("packet"), st.BytesReceived)
	require.EqualValues(t, 1, st.BatchesReceived)
	*batch.Stats.CountersSaturated = true
	require.False(t, s.Stats().CountersSaturated)
	wire, err := batch.ToProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, st.CounterEpoch, wire.Stats.CounterEpoch)
	require.NotNil(t, wire.Stats.CountersSaturated)
	other := nativeCounterSource(t)
	require.NotEqual(t, st.CounterEpoch, other.Stats().CounterEpoch)
	remote := NewGRPCSource(GRPCSourceConfig{BatchBuffer: 1})
	require.True(t, remote.Push(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}}))
	require.Empty(t, remote.Stats().CounterEpoch)
	require.False(t, remote.Stats().CountersSaturatedKnown)
	require.False(t, remote.Stats().SelectedPacketProductsKnown)
	require.Nil(t, remote.Stats().ShutdownDiscardedPacketProducts)
}

func TestNativeCountersAndDerivedSumSaturateSticky(t *testing.T) {
	for _, tc := range []struct {
		name  string
		seed  func(*AtomicStats)
		add   func(*AtomicStats)
		value func(Stats) uint64
	}{
		{"captured", func(s *AtomicStats) { s.packetsCaptured.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddCaptured() }, func(s Stats) uint64 { return s.PacketsCaptured }},
		{"forwarded", func(s *AtomicStats) { s.packetsForwarded.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddForwarded(0) }, func(s Stats) uint64 { return s.PacketsForwarded }},
		{"bytes", func(s *AtomicStats) { s.bytesReceived.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddForwarded(1) }, func(s Stats) uint64 { return s.BytesReceived }},
		{"batches", func(s *AtomicStats) { s.batchesReceived.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddBatch() }, func(s Stats) uint64 { return s.BatchesReceived }},
		{"drop", func(s *AtomicStats) { s.packetsDropped.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddDropped(1) }, func(s Stats) uint64 { return s.BatchChannelDrops }},
		{"shutdown", func(s *AtomicStats) { s.shutdownDiscards.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.addShutdownDiscards(1) }, func(s Stats) uint64 { return *s.ShutdownDiscardedPacketProducts }},
		{"queue refusal", func(s *AtomicStats) { s.batchQueueRefusedPacketProducts.Store(math.MaxUint64 - 1) }, func(s *AtomicStats) { s.AddBatchQueueRefusedPacketProducts(1) }, func(s Stats) uint64 { return s.BatchQueueRefusedPacketProducts }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLocalAtomicStats()
			tc.seed(s)
			tc.add(s)
			require.Equal(t, uint64(math.MaxUint64), tc.value(s.Snapshot()))
			require.False(t, s.Snapshot().CountersSaturated)
			tc.add(s)
			st := s.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), tc.value(st))
			require.True(t, st.CountersSaturated)
			s.AddDropped(0)
			require.True(t, s.Snapshot().CountersSaturated)
		})
	}
	s := nativeCounterSource(t)
	s.stats.AddDropped(math.MaxUint64 - 1)
	s.stats.addShutdownDiscards(2)
	st := s.Stats()
	require.Equal(t, uint64(math.MaxUint64), st.PacketsDropped)
	require.True(t, st.CountersSaturated)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte{1}}, nil, nil, nil)
	batch := <-s.Batches()
	require.Equal(t, uint64(math.MaxUint64), batch.Stats.Dropped)
	require.True(t, batch.Stats.GetCountersSaturated())
}

func TestNativeBufferReplacementFinalTailAndConcurrentSnapshots(t *testing.T) {
	s := nativeCounterSource(t)
	first, second := nativeOverflowBuffer(t), nativeOverflowBuffer(t)
	s.replacePacketBuffer(nil, first)
	epoch := s.Stats().CounterEpoch
	require.EqualValues(t, 1, s.Stats().CaptureBufferRegularDrops)
	for first.Snapshot().RegularDropped < 2 {
		first.Send(buildUDPPacket(t, 12345, "tail"))
	}
	first.Close()
	s.replacePacketBuffer(first, second)
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				st := s.Stats()
				if st.CaptureBufferRegularDrops != 3 {
					t.Errorf("recounted capture drops: %d", st.CaptureBufferRegularDrops)
				}
			}
		})
	}
	workers.Wait()
	st := s.Stats()
	require.Equal(t, epoch, st.CounterEpoch)
	require.EqualValues(t, 3, st.CaptureBufferRegularDrops)
	require.EqualValues(t, 1, st.CaptureBufferRegularCapacity)
	second.Close()
	s.replacePacketBuffer(second, nil)
	require.EqualValues(t, 3, s.Stats().CaptureBufferRegularDrops)
	require.Zero(t, s.Stats().CaptureBufferRegularCapacity)
	require.Equal(t, epoch, s.Stats().CounterEpoch)
	s.stats.captureRegular.Store(math.MaxUint64 - 1)
	third := nativeOverflowBuffer(t)
	for third.Snapshot().RegularDropped < 2 {
		third.Send(buildUDPPacket(t, 12345, "overflow"))
	}
	s.replacePacketBuffer(nil, third)
	require.Equal(t, uint64(math.MaxUint64), s.Stats().CaptureBufferRegularDrops)
	require.True(t, s.Stats().CountersSaturated)
}

func TestNativeSnapshotBarrierPreservesCausalCounters(t *testing.T) {
	s := newLocalAtomicStats()
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 1000 {
				s.AddCaptured()
				s.AddForwarded(1)
			}
		})
	}
	for range 1000 {
		st := s.Snapshot()
		require.LessOrEqual(t, st.PacketsForwarded, st.PacketsCaptured)
		require.Equal(t, st.PacketsForwarded, st.BytesReceived)
	}
	workers.Wait()
	require.EqualValues(t, 8000, s.Snapshot().PacketsCaptured)
}

func TestNativeFiniteCollectorCountsOriginalRecordsOnceWithStableBatchEpoch(t *testing.T) {
	path := finiteLocalFile(t, true, time.Unix(1, 0), time.Unix(2, 0), time.Unix(3, 0))
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 2, BatchBuffer: 2, BufferSize: 8})
	epoch := s.Stats().CounterEpoch
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	require.Len(t, batches, 2)
	st := s.Stats()
	require.Equal(t, epoch, st.CounterEpoch)
	require.EqualValues(t, 3, st.PacketsCaptured)
	require.EqualValues(t, 3, st.PacketsForwarded)
	require.Zero(t, st.PacketsDropped)
	for _, batch := range batches {
		require.Equal(t, epoch, batch.Stats.CounterEpoch)
		require.NotNil(t, batch.Stats.CountersSaturated)
		require.False(t, batch.Stats.GetCountersSaturated())
		require.LessOrEqual(t, batch.Stats.TotalCaptured, uint64(3))
	}
	s.MarkCountersSaturated()
	require.True(t, s.Stats().CountersSaturated)
	for _, batch := range batches {
		require.False(t, batch.Stats.GetCountersSaturated(), "already published raw snapshots retain historical metadata")
	}
}
