package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTCPDiagnosticJSONStatusAndNestedTopologyPreserveIndependentMetadata(t *testing.T) {
	for _, metadata := range []*management.DiagnosticCounterMetadata{nil, {}, {Version: 1, CounterEpoch: "tcp"}, {Version: 1, CounterEpoch: "tcp", CountersSaturated: true}, {Version: 99, CounterEpoch: "future"}} {
		h := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false), TcpCounters: metadata, TcpOrphanControls: math.MaxUint64, TcpReplacementDroppedBytes: 7}}
		status, err := HuntersToJSON([]*management.ConnectedHunter{h}, false)
		require.NoError(t, err)
		var got []*HunterJSON
		require.NoError(t, json.Unmarshal(status, &got))
		require.Len(t, got, 1)
		require.True(t, proto.Equal(metadata, got[0].Stats.TCPCounters))
		require.EqualValues(t, uint64(math.MaxUint64), got[0].Stats.TCPOrphanControls)
		require.Equal(t, "source", got[0].Stats.CounterEpoch)
		require.False(t, *got[0].Stats.CountersSaturated)
		node := &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{h}}}}
		encoded, err := TopologyToJSON(&management.TopologyResponse{Processor: node}, false)
		require.NoError(t, err)
		var tree TopologyNodeJSON
		require.NoError(t, json.Unmarshal(encoded, &tree))
		require.True(t, proto.Equal(metadata, tree.DownstreamProcessors[0].Hunters[0].Stats.TCPCounters))
	}
}
