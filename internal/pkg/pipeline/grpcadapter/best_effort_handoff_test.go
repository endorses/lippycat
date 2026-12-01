package grpcadapter

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestBestEffortHandoffRoundTripPresence(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, sat := range []bool{false, true} {
			input := &data.PacketBatch{Stats: &data.BatchStats{BestEffortHandedOffPacketProducts: count, CounterEpoch: "source", CountersSaturated: proto.Bool(sat), Dropped: 11, BatchChannelDrops: 9}}
			domain, err := FromPacketBatch(input)
			require.NoError(t, err)
			require.Equal(t, count != nil, domain.Stats.BestEffortHandedOffPacketProductsKnown)
			require.Equal(t, input.Stats.GetBestEffortHandedOffPacketProducts(), domain.Stats.BestEffortHandedOffPacketProducts)
			wire, err := ToPacketBatch(domain)
			require.NoError(t, err)
			require.True(t, proto.Equal(input, wire))
			if count != nil {
				*wire.Stats.BestEffortHandedOffPacketProducts = 7
				require.Equal(t, *count, domain.Stats.BestEffortHandedOffPacketProducts)
			}
			require.Equal(t, "source", domain.Stats.CounterEpoch)
			require.True(t, domain.Stats.CountersSaturatedKnown)
			require.Equal(t, sat, domain.Stats.CountersSaturated)
			require.EqualValues(t, 11, domain.Stats.Dropped)
			require.EqualValues(t, 9, domain.Stats.BatchChannelDrops)
		}
	}
}

func TestBestEffortPreSendCounterAvailability(t *testing.T) {
	for _, noStream := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, encodeError := range []*uint64{nil, proto.Uint64(0), proto.Uint64(17)} {
			wire := &data.PacketBatch{Stats: &data.BatchStats{BestEffortNoStreamPacketProducts: noStream, BestEffortEncodingErrorPacketProducts: encodeError, Dropped: 3, BatchChannelDrops: 2, CounterEpoch: "sender"}}
			batch, err := FromPacketBatch(wire)
			require.NoError(t, err)
			require.Equal(t, noStream != nil, batch.Stats.BestEffortNoStreamPacketProductsKnown)
			require.Equal(t, encodeError != nil, batch.Stats.BestEffortEncodingErrorPacketProductsKnown)
			out, err := ToPacketBatch(batch)
			require.NoError(t, err)
			require.True(t, proto.Equal(wire, out))
			if noStream != nil {
				*out.Stats.BestEffortNoStreamPacketProducts = 43
				require.Equal(t, *noStream, batch.Stats.BestEffortNoStreamPacketProducts)
			}
			if encodeError != nil {
				*out.Stats.BestEffortEncodingErrorPacketProducts = 44
				require.Equal(t, *encodeError, batch.Stats.BestEffortEncodingErrorPacketProducts)
			}
		}
	}
}

func TestDiskReplayDiscardsPreserveSeparateWirePresence(t *testing.T) {
	for _, products := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, records := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
			wire := &data.PacketBatch{Stats: &data.BatchStats{BestEffortDiskReplayDiscardedPacketProducts: products, BestEffortDiskReplayDiscardedUnknownRecords: records}}
			batch, err := FromPacketBatch(wire)
			require.NoError(t, err)
			require.Equal(t, products != nil, batch.Stats.BestEffortDiskReplayDiscardedPacketProductsKnown)
			require.Equal(t, records != nil, batch.Stats.BestEffortDiskReplayDiscardedUnknownRecordsKnown)
			out, err := ToPacketBatch(batch)
			require.NoError(t, err)
			require.True(t, proto.Equal(wire, out))
		}
	}
}

func TestDiskRetirementDiscardsPreserveSeparateWirePresence(t *testing.T) {
	for _, shutdown := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, retired := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
			wire := &data.PacketBatch{Stats: &data.BatchStats{
				BestEffortDiskShutdownDiscardedUnknownRecords:   shutdown,
				BestEffortDiskRetirementDiscardedUnknownRecords: retired,
			}}
			batch, err := FromPacketBatch(wire)
			require.NoError(t, err)
			require.Equal(t, shutdown != nil, batch.Stats.BestEffortDiskShutdownDiscardedUnknownRecordsKnown)
			require.Equal(t, retired != nil, batch.Stats.BestEffortDiskRetirementDiscardedUnknownRecordsKnown)
			out, err := ToPacketBatch(batch)
			require.NoError(t, err)
			require.True(t, proto.Equal(wire, out))
		}
	}
}
