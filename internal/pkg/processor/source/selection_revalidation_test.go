package source

import (
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalNativeSelectionRevalidationCountsTerminalRefusalOnce(t *testing.T) {
	for _, atConsumer := range []bool{false, true} {
		t.Run(map[bool]string{false: "sealing", true: "consumer"}[atConsumer], func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 10, BatchBuffer: 2})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			active, released := true, 0
			publish := func() {
				t.Helper()
				require.NoError(t, s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, func(*pipeline.PacketEnvelope) bool { return active }, func() { released++ }))
			}
			publish()
			require.Positive(t, s.ForwardingPayloadSnapshot().Bytes)
			var historical *PacketBatch
			if atConsumer {
				s.sendBatch()
				historical = <-s.Batches()
				require.NotNil(t, historical.Stats.SelectionRevalidationRejectedPacketProducts)
				require.Zero(t, historical.Stats.GetSelectionRevalidationRejectedPacketProducts())
			}
			active = false
			if atConsumer {
				historical.RunBeforeProcess()
				historical.RunBeforeProcess()
				require.Empty(t, historical.Envelopes)
				require.Zero(t, historical.Stats.GetSelectionRevalidationRejectedPacketProducts(), "consumer-time refusal cannot rewrite an earlier source snapshot")
				historical.RunAfterProcess()
				historical.RunAfterProcess()
			} else {
				s.sendBatch()
				s.sendBatch()
				require.Empty(t, s.Batches())
			}
			st := s.Stats()
			require.True(t, st.SelectionRevalidationRejectedPacketProductsKnown)
			require.EqualValues(t, 1, st.SelectionRevalidationRejectedPacketProducts)
			require.EqualValues(t, 1, st.BatchChannelDrops)
			require.EqualValues(t, 1, st.PacketsDropped, "classified subset is not added twice")
			require.Zero(t, st.BatchQueueRefusedPacketProducts)
			require.Zero(t, st.RetirementDiscards)
			require.Equal(t, 1, released)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)

			active = true
			publish()
			s.sendBatch()
			batch := <-s.Batches()
			defer batch.RunAfterProcess()
			now := s.Stats()
			require.Equal(t, st.CounterEpoch, now.CounterEpoch)
			require.Equal(t, now.CounterEpoch, batch.Stats.CounterEpoch)
			require.Equal(t, now.SelectionRevalidationRejectedPacketProducts, batch.Stats.GetSelectionRevalidationRejectedPacketProducts())
			require.Equal(t, now.BatchChannelDrops, batch.Stats.BatchChannelDrops)
			require.Equal(t, now.PacketsDropped, batch.Stats.Dropped)
			*batch.Stats.SelectionRevalidationRejectedPacketProducts = 999
			require.EqualValues(t, 1, s.Stats().SelectionRevalidationRejectedPacketProducts, "published optional values are detached")
		})
	}
}

func TestLocalSMSSelectionRevalidationKeepsPartialSurvivingOwner(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial", true: "withdrawn"}[withdraw], func(t *testing.T) {
			s := queuedSelectionSource(t)
			filter := &queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}
			s.SetApplicationFilter(filter)
			envelope := smsSourcePacket(t, "classified", "hello", 0)
			s.appendEnvelope(envelope, nil, nil, s.smsSelectionCheck(smsSourceInfo(envelope), callregistry.Lifetime{}))
			s.sendBatch()
			batch := <-s.Batches()
			defer batch.RunAfterProcess()
			delete(filter.active, "first")
			if withdraw {
				delete(filter.active, "second")
			}
			batch.RunBeforeProcess()
			batch.RunBeforeProcess()
			if withdraw {
				require.Empty(t, batch.Envelopes)
				require.EqualValues(t, 1, s.Stats().SelectionRevalidationRejectedPacketProducts)
			} else {
				require.Len(t, batch.Envelopes, 1)
				require.Equal(t, []string{"second"}, envelope.MatchedFilterIDs)
				require.Zero(t, s.Stats().SelectionRevalidationRejectedPacketProducts)
				require.Zero(t, s.Stats().PacketsDropped)
			}
		})
	}
}

func TestLocalSelectionRevalidationExcludesOtherRefusalStages(t *testing.T) {
	for _, mode := range []string{"initial miss", "malformed evidence", "opaque evidence", "native forbidden evidence", "remote authority", "native remote authority", "radius authority", "opaque diagnostic marker", "native opaque diagnostic marker", "quota", "queue", "retirement"} {
		t.Run(mode, func(t *testing.T) {
			limit := uint64(0)
			if mode == "quota" {
				limit = 1
			}
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", BatchSize: 10, BatchBuffer: 1, ForwardingPayloadBytes: limit})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			released := 0
			active := mode != "initial miss"
			guard := func(*pipeline.PacketEnvelope) bool { return active }
			requireResult := s.PublishRetainedPacket(buildTCPPacket(t, 7), nil, guard, func() { released++ })
			if mode == "initial miss" || mode == "quota" {
				require.Error(t, requireResult)
			} else {
				require.NoError(t, requireResult)
				switch mode {
				case "opaque diagnostic marker", "native opaque diagnostic marker":
					envelope := s.currentBatch[0]
					envelope.SelectionRevalidationOpaque = true
					active = false
					if mode == "opaque diagnostic marker" {
						s.currentBatchPolicyChecks[envelope] = selectionPolicyCheck(func(*pipeline.PacketEnvelope) bool { return false })
					}
					s.sendBatch()
				case "native forbidden evidence":
					s.currentBatch[0].CaptureSelectionProof = []byte("forbidden")
					s.sendBatch()
				case "native remote authority":
					active = false
					s.currentBatch[0].LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"local": {1}}, RemoteSignalling: &pipeline.RemoteSignallingSelection{CallID: "opaque"}}
					s.sendBatch()
				case "remote authority":
					envelope := s.currentBatch[0]
					envelope.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"local": {1}}, RemoteSignalling: &pipeline.RemoteSignallingSelection{CallID: "opaque"}}
					s.currentBatchPolicyChecks[envelope] = selectionPolicyCheck(func(*pipeline.PacketEnvelope) bool { return false })
					s.sendBatch()
				case "radius authority":
					envelope := s.currentBatch[0]
					envelope.RADIUS = &radius.Observation{}
					s.currentBatchPolicyChecks[envelope] = selectionPolicyCheck(func(*pipeline.PacketEnvelope) bool { return false })
					s.sendBatch()
				case "malformed evidence", "opaque evidence":
					// Exercise a captured bool check independently of the ordinary
					// native wrapper: a failed validity check is not policy withdrawal.
					envelope := s.currentBatch[0]
					envelope.CaptureSelectionProof = []byte("opaque")
					if mode == "malformed evidence" {
						envelope.LearnedCaptureEvidence = &learnedevidence.LearnedCaptureEvidence{}
					}
					s.currentBatchPolicyChecks[envelope] = selectionPolicyCheck(func(*pipeline.PacketEnvelope) bool { return false })
					s.sendBatch()
				case "queue":
					s.batches <- &PacketBatch{}
					s.sendBatch()
					<-s.batches
				case "retirement":
					s.sendBatch()
					s.closeForwardingPayloads(true)
				}
			}
			require.Equal(t, 1, released)
			require.Zero(t, s.Stats().SelectionRevalidationRejectedPacketProducts)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestLocalOpaquePolicyGatewayRefusalRemainsUnclassified(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{BatchSize: 10, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	released := 0
	s.appendPolicyPacket(&policyCapture{envelope: &pipeline.PacketEnvelope{Data: []byte("selected")}, check: func(*pipeline.PacketEnvelope) bool { return false }}, func() { released++ })
	s.sendBatch()
	require.Empty(t, s.Batches())
	require.Equal(t, 1, released)
	require.EqualValues(t, 1, s.Stats().BatchChannelDrops)
	require.Zero(t, s.Stats().SelectionRevalidationRejectedPacketProducts)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLocalSelectionRevalidationCounterSaturationAndBarrier(t *testing.T) {
	s := newLocalAtomicStats()
	s.selectionRevalidationRejectedPacketProducts.Store(math.MaxUint64 - 1)
	s.AddSelectionRevalidationRejectedPacketProducts(1)
	require.Equal(t, uint64(math.MaxUint64), s.Snapshot().SelectionRevalidationRejectedPacketProducts)
	require.False(t, s.Snapshot().CountersSaturated)
	s.AddSelectionRevalidationRejectedPacketProducts(1)
	require.True(t, s.Snapshot().CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), s.Snapshot().SelectionRevalidationRejectedPacketProducts)
	require.False(t, NewGRPCSource(GRPCSourceConfig{}).Stats().SelectionRevalidationRejectedPacketProductsKnown)

	coherent := newLocalAtomicStats()
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 1000 {
				coherent.AddSelectionRevalidationRejectedPacketProducts(1)
			}
		})
	}
	for range 1000 {
		st := coherent.Snapshot()
		require.Equal(t, st.SelectionRevalidationRejectedPacketProducts, st.BatchChannelDrops)
		require.Equal(t, st.SelectionRevalidationRejectedPacketProducts, st.PacketsDropped)
	}
	workers.Wait()
	require.EqualValues(t, 4000, coherent.Snapshot().SelectionRevalidationRejectedPacketProducts)
}

func TestLocalSelectionRevalidationOptionalConversion(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(9)} {
		batch := &PacketBatch{Stats: &data.BatchStats{SelectionRevalidationRejectedPacketProducts: count}}
		wire, err := batch.ToProtoBatchE()
		require.NoError(t, err)
		require.Equal(t, count, wire.Stats.SelectionRevalidationRejectedPacketProducts)
		if count != nil {
			want := *count
			*wire.Stats.SelectionRevalidationRejectedPacketProducts = 999
			require.Equal(t, want, *count)
		}
	}
}
