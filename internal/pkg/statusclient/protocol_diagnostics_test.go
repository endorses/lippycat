package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestProtocolDiagnosticJSONPreservesOwnerMetadataAndNestedPlacement(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "saturated"} {
		t.Run(state, func(t *testing.T) {
			var retry *management.SIPRetryTelemetry
			var writer *management.PcapWriterTelemetry
			if state != "absent" {
				retry = &management.SIPRetryTelemetry{Counters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "retry"}}
				writer = &management.PcapWriterTelemetry{
					WriterCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "writer"},
					LifecycleCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "lifecycle"},
				}
			}
			if state == "empty" {
				retry.Counters.CounterEpoch = ""
				writer.WriterCounters.CounterEpoch = ""
			}
			if state == "future" {
				retry.Counters.Version = 99
				writer.LifecycleCounters.Version = 99
			}
			if state == "maximum" || state == "saturated" {
				retry.RetriesSeen, writer.SuppressedLatePackets = math.MaxUint64, math.MaxUint64
				writer.TombstoneCapacityEvictions = math.MaxUint64
			}
			if state == "saturated" {
				retry.Counters.CountersSaturated, writer.WriterCounters.CountersSaturated = true, true
			}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{SipRetry: retry, PcapWriter: writer}}
			status, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var decoded StatusJSON
			require.NoError(t, json.Unmarshal(status, &decoded))
			require.True(t, proto.Equal(retry, decoded.SIPRetry))
			require.True(t, proto.Equal(writer, decoded.PCAPWriter))
			node := &management.ProcessorNode{SipRetry: retry, PcapWriter: writer, DownstreamProcessors: []*management.ProcessorNode{{SipRetry: retry, PcapWriter: writer}}}
			topology, err := TopologyToJSON(&management.TopologyResponse{Processor: node}, false)
			require.NoError(t, err)
			var tree TopologyNodeJSON
			require.NoError(t, json.Unmarshal(topology, &tree))
			require.True(t, proto.Equal(retry, tree.SIPRetry))
			require.True(t, proto.Equal(writer, tree.PCAPWriter))
			require.Len(t, tree.DownstreamProcessors, 1)
			require.True(t, proto.Equal(retry, tree.DownstreamProcessors[0].SIPRetry))
			require.True(t, proto.Equal(writer, tree.DownstreamProcessors[0].PCAPWriter))
			if writer != nil {
				owned := processorNodeToJSON(node)
				writer.LifecycleCounters.CounterEpoch = "changed"
				require.Equal(t, "lifecycle", owned.PCAPWriter.LifecycleCounters.CounterEpoch)
			}
		})
	}
}
