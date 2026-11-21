package grpcadapter

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestObservedCaptureBoundaryRefusedAttemptsRoundTripPresence(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, sat := range []bool{false, true} {
			input := &data.PacketBatch{Stats: &data.BatchStats{ObservedCaptureBoundaryRefusedAttempts: count, CounterEpoch: "source", CountersSaturated: proto.Bool(sat), Dropped: 11, BatchChannelDrops: 9}}
			domain, err := FromPacketBatch(input)
			require.NoError(t, err)
			require.Equal(t, count != nil, domain.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown)
			require.Equal(t, input.Stats.GetObservedCaptureBoundaryRefusedAttempts(), domain.Stats.ObservedCaptureBoundaryRefusedAttempts)
			wire, err := ToPacketBatch(domain)
			require.NoError(t, err)
			require.True(t, proto.Equal(input, wire))
			if count != nil {
				*wire.Stats.ObservedCaptureBoundaryRefusedAttempts = 7
				require.Equal(t, *count, domain.Stats.ObservedCaptureBoundaryRefusedAttempts)
			}
			require.Equal(t, "source", domain.Stats.CounterEpoch)
			require.True(t, domain.Stats.CountersSaturatedKnown)
			require.Equal(t, sat, domain.Stats.CountersSaturated)
			require.EqualValues(t, 11, domain.Stats.Dropped)
			require.EqualValues(t, 9, domain.Stats.BatchChannelDrops)
		}
	}
}
