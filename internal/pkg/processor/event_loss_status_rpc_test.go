//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossHeartbeatReachesStatusTopologyAndJSON(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()
	send := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Status: management.HunterStatus_STATUS_STOPPING, Stats: stats}))
		_, err := stream.Recv()
		require.NoError(t, err)
	}
	check := func(want *management.EventLossStatus) {
		t.Helper()
		status, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		require.Len(t, status.Hunters, 1)
		require.Len(t, topology.Processor.Hunters, 1)
		for _, h := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.True(t, proto.Equal(want, h.Stats.EventLossStatus))
			encoded, err := statusclient.HunterToJSON(h, false)
			require.NoError(t, err)
			var output struct {
				Stats map[string]json.RawMessage `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(encoded, &output))
			if want == nil {
				require.NotContains(t, output.Stats, "event_loss_status")
				continue
			}
			require.Contains(t, output.Stats, "event_loss_status")
			var value management.EventLossStatus
			require.NoError(t, json.Unmarshal(output.Stats["event_loss_status"], &value))
			require.True(t, proto.Equal(want, &value))
			h.Stats.EventLossStatus.Version = 999
			if h.Stats.EventLossStatus.Producer != nil {
				h.Stats.EventLossStatus.Producer.Spool.Available = false
			}
		}
	}
	check(nil)
	for _, value := range []*management.EventLossStatus{{}, {Version: 1, SourceNodeId: "edge", CollectorEpoch: "collector"}, {Version: 2}} {
		send(&management.HunterStats{EventLossStatus: value})
		check(value)
	}
	value := &management.EventLossStatus{Version: 1, SourceNodeId: "edge", CollectorEpoch: "collector", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "dispatcher", UnassignedRefusals: 4, AssignedRefusals: 9, CountersSaturated: true}, Producer: &management.EventLossProducerStatus{SourceNodeId: "edge", ProducerSessionId: "producer", SinkAttached: true, LocalLossGroups: 1, Terminal: true, BatchSequenceExhausted: true, CountOnlyOverflow: true, Saturated: true, LocalPending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_TRANSPORT, CountOnly: 3, ExactEvents: 2, RangeUnits: 1, Saturated: true}}, Spool: &management.EventLossSpoolStatus{Available: true, IdentitySet: true, Homogeneous: true, SourceNodeId: "edge", ProducerSessionId: "producer", Durable: true, Closed: true, DurabilityUncertain: true, CheckpointRequired: true, CleanupFailed: true, Pending: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_DISPATCH, CountOnly: 1}}, Retained: []*management.EventLossKindStatus{{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_BUFFER, ExactEvents: 2, RangeUnits: 1}}, PendingMetadataUnits: 1, PendingMetadataBytes: 10, PendingMetadataUnitLimit: 1, PendingMetadataByteLimit: 10, PendingMetadataCapacityFull: true, LastEventSequence: 12, LastBatchSequence: 8, RetiredBatchSequence: 4, OfferedBatchSequence: 6, LossOfferedBatchSequence: 7, Saturated: true}}}
	send(&management.HunterStats{EventLossStatus: value})
	check(value)
	expected := proto.Clone(value).(*management.EventLossStatus)
	value.Producer.LocalPending[0].CountOnly = 999
	check(expected)
	direct, err := p.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	direct.Hunters[0].Stats.EventLossStatus.Producer.Spool.Pending[0].CountOnly = 999
	check(expected)
	send(nil)
	check(expected)
	send(&management.HunterStats{})
	check(nil)
	send(&management.HunterStats{EventLossStatus: expected})
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	check(nil)
}
