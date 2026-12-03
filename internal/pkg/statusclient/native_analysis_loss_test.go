package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNativeAnalysisLossJSONUsesIndependentSourceAndBatchCounts(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		hunter := &management.ConnectedHunter{Stats: &management.HunterStats{
			NativeAnalysisLostOriginalRecords: count, CounterEpoch: "native-run", PacketsDropped: 8,
			ForwardingMetadataEncodingErrorPacketProducts:   count,
			NativeOriginalConversionFailedAttempts:          count,
			ApplicationFilterRejectedPacketProducts:         count,
			NativeSipMetadataRetentionRefusedPacketProducts: count,
		}}
		batchStats := &data.BatchStats{
			NativeAnalysisLostOriginalRecords: proto.Uint64(0), CounterEpoch: "prior-run", Dropped: 3,
			ForwardingMetadataEncodingErrorPacketProducts:   proto.Uint64(2),
			NativeOriginalConversionFailedAttempts:          proto.Uint64(5),
			ApplicationFilterRejectedPacketProducts:         proto.Uint64(4),
			NativeSipMetadataRetentionRefusedPacketProducts: proto.Uint64(6),
		}
		report := &management.PacketBatchReportSet{Version: 1, Reports: []*management.PacketBatchReport{{Stats: batchStats}}}
		node := &management.ProcessorNode{Hunters: []*management.ConnectedHunter{hunter}, PacketBatchReports: report}

		body, err := HunterToJSON(hunter, false)
		require.NoError(t, err)
		var details HunterJSON
		require.NoError(t, json.Unmarshal(body, &details))
		require.Equal(t, count, details.Stats.NativeAnalysisLostOriginalRecords)
		require.Equal(t, count, details.Stats.ForwardingMetadataEncodingErrorPacketProducts)
		require.Equal(t, count, details.Stats.NativeOriginalConversionFailedAttempts)
		require.Equal(t, count, details.Stats.NativeSIPMetadataRetentionRefusedPacketProducts)
		require.Equal(t, count, details.Stats.ApplicationFilterRejectedPacketProducts)
		require.EqualValues(t, 8, details.Stats.PacketsDropped)
		body, err = TopologyToJSON(&management.TopologyResponse{Processor: node}, true)
		require.NoError(t, err)
		var topology TopologyNodeJSON
		require.NoError(t, json.Unmarshal(body, &topology))
		require.Equal(t, count, topology.Hunters[0].Stats.NativeAnalysisLostOriginalRecords)
		require.Equal(t, "native-run", topology.Hunters[0].Stats.CounterEpoch)
		require.Equal(t, "prior-run", topology.PacketBatchReports.Reports[0].Stats.CounterEpoch)
		require.Equal(t, proto.Uint64(0), topology.PacketBatchReports.Reports[0].Stats.NativeAnalysisLostOriginalRecords)
		require.Equal(t, proto.Uint64(2), topology.PacketBatchReports.Reports[0].Stats.ForwardingMetadataEncodingErrorPacketProducts)
		require.Equal(t, proto.Uint64(5), topology.PacketBatchReports.Reports[0].Stats.NativeOriginalConversionFailedAttempts)
		require.Equal(t, proto.Uint64(6), topology.PacketBatchReports.Reports[0].Stats.NativeSipMetadataRetentionRefusedPacketProducts)
		require.EqualValues(t, 3, topology.PacketBatchReports.Reports[0].Stats.Dropped)
		require.Equal(t, proto.Uint64(4), topology.PacketBatchReports.Reports[0].Stats.ApplicationFilterRejectedPacketProducts)

		body, err = StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{PacketBatchReports: report}}, false)
		require.NoError(t, err)
		var status StatusJSON
		require.NoError(t, json.Unmarshal(body, &status))
		require.Equal(t, proto.Uint64(0), status.PacketBatchReports.Reports[0].Stats.NativeAnalysisLostOriginalRecords)
		detached := processorNodeToJSON(node)
		if count != nil {
			original := *count
			*count = 9
			require.Equal(t, original, *detached.Hunters[0].Stats.NativeAnalysisLostOriginalRecords)
			require.Equal(t, original, *detached.Hunters[0].Stats.ForwardingMetadataEncodingErrorPacketProducts)
			require.Equal(t, original, *detached.Hunters[0].Stats.NativeOriginalConversionFailedAttempts)
			require.Equal(t, original, *detached.Hunters[0].Stats.NativeSIPMetadataRetentionRefusedPacketProducts)
			require.Equal(t, original, *detached.Hunters[0].Stats.ApplicationFilterRejectedPacketProducts)
		}
		*batchStats.ApplicationFilterRejectedPacketProducts = 9
		require.Equal(t, proto.Uint64(4), detached.PacketBatchReports.Reports[0].Stats.ApplicationFilterRejectedPacketProducts)
		*batchStats.NativeAnalysisLostOriginalRecords = 9
		require.Zero(t, detached.PacketBatchReports.Reports[0].Stats.GetNativeAnalysisLostOriginalRecords())
		*batchStats.ForwardingMetadataEncodingErrorPacketProducts = 9
		*batchStats.NativeOriginalConversionFailedAttempts = 9
		*batchStats.NativeSipMetadataRetentionRefusedPacketProducts = 9
		require.EqualValues(t, 2, detached.PacketBatchReports.Reports[0].Stats.GetForwardingMetadataEncodingErrorPacketProducts())
		require.EqualValues(t, 5, detached.PacketBatchReports.Reports[0].Stats.GetNativeOriginalConversionFailedAttempts())
		require.EqualValues(t, 6, detached.PacketBatchReports.Reports[0].Stats.GetNativeSipMetadataRetentionRefusedPacketProducts())
	}
}
