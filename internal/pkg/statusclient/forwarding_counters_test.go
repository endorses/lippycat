package statusclient

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestForwardingCountersJSONAvailabilityAndReceiverPlacement(t *testing.T) {
	for _, state := range []string{"absent", "zero", "value", "future"} {
		t.Run(state, func(t *testing.T) {
			var value *management.ForwardingCounters
			if state != "absent" {
				value = &management.ForwardingCounters{Version: 1, CounterEpoch: "forwarding"}
			}
			if state == "value" {
				value.DroppedBatchAttempts = 7
				value.DroppedPacketProducts = 9
			}
			if state == "future" {
				value.Version = 99
			}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{UpstreamRoute: &management.RouteStatus{ForwardingCounters: value}}}
			status, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			topology, err := TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{ForwardingCounters: value}}, false)
			require.NoError(t, err)
			for _, raw := range [][]byte{status, topology} {
				var got map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(raw, &got))
				require.Equal(t, state != "absent", got["forwarding_counters"] != nil)
			}
			var nested struct {
				Route    *management.RouteStatus        `json:"upstream_route"`
				Counters *management.ForwardingCounters `json:"forwarding_counters"`
			}
			require.NoError(t, json.Unmarshal(status, &nested))
			require.Equal(t, nested.Route.ForwardingCounters, nested.Counters)
			if value != nil {
				snapshot := processorNodeToJSON(&management.ProcessorNode{ForwardingCounters: value})
				value.CounterEpoch = "mutated"
				require.Equal(t, "forwarding", snapshot.ForwardingCounters.CounterEpoch)
			}
		})
	}
}
