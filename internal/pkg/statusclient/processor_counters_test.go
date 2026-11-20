package statusclient

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestProcessorCountersJSONReceiverAndRegistrationPlacement(t *testing.T) {
	for _, state := range []string{"absent", "zero", "value", "future"} {
		t.Run(state, func(t *testing.T) {
			var work *management.PacketWorkCounters
			var receipt *management.PacketReceiptCounters
			if state != "absent" {
				work = &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor"}
				receipt = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
			}
			if state == "value" {
				work.ProcessedPacketProducts = 7
				receipt.AcceptedPacketProducts = 9
			}
			if state == "future" {
				work.Version = 99
				receipt.Version = 99
			}
			hunter := &management.ConnectedHunter{HunterId: "edge", PacketReceiptCounters: receipt}
			status, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{PacketWorkCounters: work}, Hunters: []*management.ConnectedHunter{hunter}}, false)
			require.NoError(t, err)
			topology, err := TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{PacketWorkCounters: work, Hunters: []*management.ConnectedHunter{hunter}}}, false)
			require.NoError(t, err)
			for _, raw := range [][]byte{status, topology} {
				var got map[string]any
				require.NoError(t, json.Unmarshal(raw, &got))
				require.Equal(t, state != "absent", got["packet_work_counters"] != nil)
			}
			raw, err := HunterToJSON(hunter, false)
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(raw, &got))
			require.Equal(t, state != "absent", got["packet_receipt_counters"] != nil)
			require.Nil(t, got["stats"], "receiver receipt is not source-provided statistics")
			if work != nil {
				node := processorNodeToJSON(&management.ProcessorNode{PacketWorkCounters: work})
				source := hunterToJSON(hunter)
				work.CounterEpoch = "changed"
				receipt.CounterEpoch = "changed"
				require.Equal(t, "processor", node.PacketWorkCounters.CounterEpoch)
				require.Equal(t, "registration", source.PacketReceiptCounters.CounterEpoch)
			}
		})
	}
}
