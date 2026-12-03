package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestQueuedBoundaryRefusedPacketProductsRoundTripPresence(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		for _, sat := range []bool{false, true} {
			input := &data.PacketBatch{Stats: &data.BatchStats{
				QueuedBoundaryRefusedPacketProducts: count, PrequeueBoundaryRefusedPacketProducts: count, NativeAnalysisLostOriginalRecords: count,
				NativeOriginalConversionFailedAttempts:          count,
				NativeSipMetadataRetentionRefusedPacketProducts: count,
				ApplicationFilterRejectedPacketProducts:         count,
				CaptureQueueDestinationRefusedPacketProducts:    count,
				CaptureQueueShutdownRefusedPacketProducts:       count,
				CounterEpoch: "source", CountersSaturated: proto.Bool(sat), Dropped: 11, BatchChannelDrops: 9,
			}}
			domain, err := FromPacketBatch(input)
			require.NoError(t, err)
			require.Equal(t, count != nil, domain.Stats.QueuedBoundaryRefusedPacketProductsKnown)
			require.Equal(t, input.Stats.GetQueuedBoundaryRefusedPacketProducts(), domain.Stats.QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, count != nil, domain.Stats.PrequeueBoundaryRefusedPacketProductsKnown)
			require.Equal(t, input.Stats.GetPrequeueBoundaryRefusedPacketProducts(), domain.Stats.PrequeueBoundaryRefusedPacketProducts)
			require.Equal(t, count != nil, domain.Stats.NativeAnalysisLostOriginalRecordsKnown)
			require.Equal(t, input.Stats.GetNativeAnalysisLostOriginalRecords(), domain.Stats.NativeAnalysisLostOriginalRecords)
			require.Equal(t, count != nil, domain.Stats.NativeOriginalConversionFailedAttemptsKnown)
			require.Equal(t, count != nil, domain.Stats.NativeSIPMetadataRetentionRefusedPacketProductsKnown)
			require.Equal(t, count != nil, domain.Stats.ApplicationFilterRejectedPacketProductsKnown)
			require.Equal(t, count != nil, domain.Stats.CaptureQueueDestinationRefusedPacketProductsKnown)
			require.Equal(t, count != nil, domain.Stats.CaptureQueueShutdownRefusedPacketProductsKnown)
			require.Equal(t, input.Stats.GetNativeOriginalConversionFailedAttempts(), domain.Stats.NativeOriginalConversionFailedAttempts)
			require.Equal(t, input.Stats.GetNativeSipMetadataRetentionRefusedPacketProducts(), domain.Stats.NativeSIPMetadataRetentionRefusedPacketProducts)
			require.Equal(t, input.Stats.GetCaptureQueueDestinationRefusedPacketProducts(), domain.Stats.CaptureQueueDestinationRefusedPacketProducts)
			require.Equal(t, input.Stats.GetCaptureQueueShutdownRefusedPacketProducts(), domain.Stats.CaptureQueueShutdownRefusedPacketProducts)
			wire, err := ToPacketBatch(domain)
			require.NoError(t, err)
			require.True(t, proto.Equal(input, wire))
			if count != nil {
				*wire.Stats.QueuedBoundaryRefusedPacketProducts = 7
				*wire.Stats.PrequeueBoundaryRefusedPacketProducts = 8
				*wire.Stats.NativeAnalysisLostOriginalRecords = 9
				*wire.Stats.NativeOriginalConversionFailedAttempts = 10
				*wire.Stats.NativeSipMetadataRetentionRefusedPacketProducts = 10
				*wire.Stats.ApplicationFilterRejectedPacketProducts = 10
				require.Equal(t, *count, domain.Stats.ApplicationFilterRejectedPacketProducts)
				*wire.Stats.CaptureQueueDestinationRefusedPacketProducts = 10
				*wire.Stats.CaptureQueueShutdownRefusedPacketProducts = 10
				require.Equal(t, *count, domain.Stats.QueuedBoundaryRefusedPacketProducts)
				require.Equal(t, *count, domain.Stats.PrequeueBoundaryRefusedPacketProducts)
				require.Equal(t, *count, domain.Stats.NativeAnalysisLostOriginalRecords)
				require.Equal(t, *count, domain.Stats.NativeOriginalConversionFailedAttempts)
				require.Equal(t, *count, domain.Stats.NativeSIPMetadataRetentionRefusedPacketProducts)
				require.Equal(t, *count, domain.Stats.CaptureQueueDestinationRefusedPacketProducts)
				require.Equal(t, *count, domain.Stats.CaptureQueueShutdownRefusedPacketProducts)
			}
			require.Equal(t, "source", domain.Stats.CounterEpoch)
			require.True(t, domain.Stats.CountersSaturatedKnown)
			require.Equal(t, sat, domain.Stats.CountersSaturated)
			require.EqualValues(t, 11, domain.Stats.Dropped)
			require.EqualValues(t, 9, domain.Stats.BatchChannelDrops)
		}
	}
}
