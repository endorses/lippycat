package statusclient

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPacketBatchReportsJSONRemainReceiverOwned(t *testing.T) {
	for _, state := range []string{"unavailable", "empty", "report", "future"} {
		t.Run(state, func(t *testing.T) {
			var reports *management.PacketBatchReportSet
			if state != "unavailable" {
				reports = &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver"}
			}
			if state == "report" {
				reports.Reports = []*management.PacketBatchReport{{OwnerEpoch: "owner", PeerId: "peer", SourceId: "origin", Stats: &data.BatchStats{TotalCaptured: 19}}}
			}
			if state == "future" {
				reports.Version = 99
			}
			status, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{PacketBatchReports: reports}}, false)
			require.NoError(t, err)
			topology, err := TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{PacketBatchReports: reports}}, false)
			require.NoError(t, err)
			for _, raw := range [][]byte{status, topology} {
				var decoded map[string]any
				require.NoError(t, json.Unmarshal(raw, &decoded))
				value, ok := decoded["packet_batch_reports"]
				require.Equal(t, state != "unavailable", ok)
				if ok {
					require.Equal(t, "receiver", value.(map[string]any)["receiver_id"])
				}
			}
			snapshot := processorNodeToJSON(&management.ProcessorNode{PacketBatchReports: reports})
			if reports != nil {
				reports.ReceiverId = "changed"
				require.Equal(t, "receiver", snapshot.PacketBatchReports.ReceiverId)
			}
		})
	}
}
