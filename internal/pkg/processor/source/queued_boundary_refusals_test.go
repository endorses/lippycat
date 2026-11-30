package source

import (
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalQueuedBoundaryRefusalSettlesOnce(t *testing.T) {
	for _, consumer := range []bool{false, true} {
		t.Run(map[bool]string{false: "seal", true: "consumer"}[consumer], func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 10, BatchBuffer: 2})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			active := true
			releases := 0
			calls := 0
			for i := 0; i < 2; i++ {
				require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, uint32(7+i)), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases++ }))
			}
			rejected := s.currentBatch[0]
			s.currentBatchPolicyChecks[rejected] = selectionPolicyCheck(func(*pipeline.PacketEnvelope) bool { calls++; return active }, opaqueSelectionCheck)
			var batch *PacketBatch
			if consumer {
				s.sendBatch()
				batch = <-s.Batches()
				require.Zero(t, batch.Stats.GetQueuedBoundaryRefusedPacketProducts())
				require.Equal(t, 1, calls)
			}
			active = false
			if consumer {
				batch.RunBeforeProcess()
				batch.RunBeforeProcess()
			} else {
				s.sendBatch()
				s.sendBatch()
				batch = <-s.Batches()
			}
			require.Len(t, batch.Envelopes, 1, "one surviving product remains deliverable")
			require.Equal(t, 1, releases)
			require.Equal(t, map[bool]int{false: 1, true: 2}[consumer], calls, "removed product never rechecked")
			if consumer {
				require.Zero(t, batch.Stats.GetQueuedBoundaryRefusedPacketProducts(), "consumer refusal cannot rewrite the sealed snapshot")
				require.EqualValues(t, 2, batch.Stats.GetSelectedPacketProducts())
			} else {
				require.EqualValues(t, 1, batch.Stats.GetQueuedBoundaryRefusedPacketProducts(), "seal includes its own selection refusals")
				require.EqualValues(t, 1, batch.Stats.GetSelectedPacketProducts())
			}
			st := s.Stats()
			require.Equal(t, batch.Stats.GetSelectedPacketProducts(), st.SelectedPacketProducts, "consumer retry cannot manufacture another selection")
			require.True(t, st.QueuedBoundaryRefusedPacketProductsKnown)
			require.EqualValues(t, 1, st.QueuedBoundaryRefusedPacketProducts)
			require.EqualValues(t, 1, st.BatchChannelDrops)
			require.EqualValues(t, 1, st.PacketsDropped)
			require.Zero(t, st.SelectionRevalidationRejectedPacketProducts)
			require.Zero(t, st.BatchQueueRefusedPacketProducts)
			require.Zero(t, st.RetirementDiscards)
			batch.ReleaseForwardingPayloads()
			batch.RunAfterProcess()
			batch.RunAfterProcess()
			require.Equal(t, 2, releases)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			s.sendBatch()
			require.Empty(t, s.Batches())
			require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
			require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, 20), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases++ }))
			s.sendBatch()
			next := <-s.Batches()
			require.EqualValues(t, 1, next.Stats.GetQueuedBoundaryRefusedPacketProducts())
			*next.Stats.QueuedBoundaryRefusedPacketProducts = 999
			require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
			next.ReleaseForwardingPayloads()
			next.RunAfterProcess()
			require.Equal(t, 3, releases)
		})
	}
}

func TestLocalQueuedBoundaryNativeOpaqueEvidence(t *testing.T) {
	for _, forbidden := range []bool{false, true} {
		t.Run(map[bool]string{false: "opaque-validator", true: "forbidden-artifact"}[forbidden], func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 10, BatchBuffer: 1})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			active := true
			released := 0
			require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, func(*pipeline.PacketEnvelope) bool { return active }, func() { released++ }))
			if forbidden {
				s.currentBatch[0].CaptureSelectionProof = []byte("forbidden")
			} else {
				s.currentBatch[0].SelectionRevalidationOpaque = true
				active = false
			}
			s.sendBatch()
			s.sendBatch()
			require.Empty(t, s.Batches())
			require.Equal(t, 1, released)
			require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
			require.EqualValues(t, 1, s.Stats().BatchChannelDrops)
			require.Zero(t, s.Stats().SelectionRevalidationRejectedPacketProducts)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			s.Stop()
			s.Stop()
			require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
		})
	}
}

func TestLocalQueuedBoundaryRefusalExcludesOtherStages(t *testing.T) {
	for _, mode := range []string{"initial", "ordinary", "resource", "queue", "retirement"} {
		t.Run(mode, func(t *testing.T) {
			limit := uint64(0)
			if mode == "resource" {
				limit = 1
			}
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 10, BatchBuffer: 1, ForwardingPayloadBytes: limit})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			active := mode != "initial"
			released := 0
			err := s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, func(*pipeline.PacketEnvelope) bool { return active }, func() { released++ })
			if mode == "initial" || mode == "resource" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				switch mode {
				case "ordinary":
					active = false
					s.sendBatch()
					require.EqualValues(t, 1, s.Stats().SelectionRevalidationRejectedPacketProducts)
				case "queue":
					s.batches <- &PacketBatch{}
					s.sendBatch()
					<-s.batches
					require.EqualValues(t, 1, s.Stats().BatchQueueRefusedPacketProducts)
				case "retirement":
					s.sendBatch()
					s.closeForwardingPayloads(true)
					require.EqualValues(t, 1, s.Stats().RetirementDiscards)
				}
			}
			require.Equal(t, 1, released)
			require.Zero(t, s.Stats().QueuedBoundaryRefusedPacketProducts)
			if mode == "queue" || mode == "retirement" {
				require.EqualValues(t, 1, s.Stats().SelectedPacketProducts)
			} else {
				require.Zero(t, s.Stats().SelectedPacketProducts)
			}
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestLocalQueuedBoundaryCounterQualificationAndBarrier(t *testing.T) {
	require.False(t, NewAtomicStats().Snapshot().QueuedBoundaryRefusedPacketProductsKnown)
	require.False(t, NewGRPCSource(GRPCSourceConfig{}).Stats().QueuedBoundaryRefusedPacketProductsKnown)
	s := newLocalAtomicStats()
	initial := s.Snapshot()
	require.True(t, initial.QueuedBoundaryRefusedPacketProductsKnown)
	require.NotEmpty(t, initial.CounterEpoch)
	for _, seedStage := range []bool{false, true} {
		s := newLocalAtomicStats()
		if seedStage {
			s.queuedBoundaryRefusedPacketProducts.Store(math.MaxUint64 - 1)
		} else {
			s.packetsDropped.Store(math.MaxUint64 - 1)
		}
		s.AddQueuedBoundaryRefusedPacketProducts(1)
		require.False(t, s.Snapshot().CountersSaturated)
		s.AddQueuedBoundaryRefusedPacketProducts(0)
		require.False(t, s.Snapshot().CountersSaturated)
		s.AddQueuedBoundaryRefusedPacketProducts(1)
		require.True(t, s.Snapshot().CountersSaturated)
		if seedStage {
			require.Equal(t, uint64(math.MaxUint64), s.Snapshot().QueuedBoundaryRefusedPacketProducts)
		} else {
			require.Equal(t, uint64(math.MaxUint64), s.Snapshot().BatchChannelDrops)
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				s.AddQueuedBoundaryRefusedPacketProducts(1)
			}
		})
	}
	for range 1000 {
		st := s.Snapshot()
		require.Equal(t, st.QueuedBoundaryRefusedPacketProducts, st.BatchChannelDrops)
		require.Equal(t, st.BatchChannelDrops, st.PacketsDropped)
	}
	wg.Wait()
	require.EqualValues(t, 4000, s.Snapshot().QueuedBoundaryRefusedPacketProducts)
	require.Zero(t, initial.QueuedBoundaryRefusedPacketProducts)
}

func TestLocalQueuedBoundaryOptionalConversion(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		batch := &PacketBatch{Stats: &data.BatchStats{QueuedBoundaryRefusedPacketProducts: count}}
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.Equal(t, count, wire.Stats.QueuedBoundaryRefusedPacketProducts)
		if count != nil {
			want := *count
			*wire.Stats.QueuedBoundaryRefusedPacketProducts = 42
			require.Equal(t, want, *count)
		}
	}
}
