//go:build all

package processor

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossDeliveryCollectorActualHeartbeatStatusTopologyJSON(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	registration, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.CloseSend()) }()
	collector := hunterstats.New()
	var current *management.EventLossStatus
	collector.SetEventLossProvider(func() *management.EventLossStatus { return current })
	send := func(stats *management.HunterStats) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "edge", HeartbeatGeneration: registration.HeartbeatGeneration, Stats: stats}))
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
		for _, pretty := range []bool{false, true} {
			statusJSON, err := statusclient.HuntersToJSON(status.Hunters, pretty)
			require.NoError(t, err)
			var hunterList []statusclient.HunterJSON
			require.NoError(t, json.Unmarshal(statusJSON, &hunterList))
			require.Len(t, hunterList, 1)
			require.True(t, proto.Equal(want, hunterList[0].Stats.EventLossStatus), "want=%v got=%v", want, hunterList[0].Stats.EventLossStatus)
			topologyJSON, err := statusclient.TopologyToJSON(topology, pretty)
			require.NoError(t, err)
			var output struct {
				Hunters []struct {
					Stats struct {
						EventLossStatus *management.EventLossStatus `json:"event_loss_status"`
					} `json:"stats"`
				} `json:"hunters"`
			}
			require.NoError(t, json.Unmarshal(topologyJSON, &output))
			require.Len(t, output.Hunters, 1)
			require.True(t, proto.Equal(want, output.Hunters[0].Stats.EventLossStatus))
		}
		for _, hunter := range []*management.ConnectedHunter{status.Hunters[0], topology.Processor.Hunters[0]} {
			require.True(t, proto.Equal(want, hunter.Stats.EventLossStatus))
			for _, pretty := range []bool{false, true} {
				encoded, err := statusclient.HunterToJSON(hunter, pretty)
				require.NoError(t, err)
				var output struct {
					Stats struct {
						EventLossStatus *management.EventLossStatus `json:"event_loss_status"`
					} `json:"stats"`
				}
				require.NoError(t, json.Unmarshal(encoded, &output))
				require.True(t, proto.Equal(want, output.Stats.EventLossStatus))
			}
			if hunter.Stats.EventLossStatus != nil && hunter.Stats.EventLossStatus.Producer != nil {
				hunter.Stats.EventLossStatus.Producer.Spool.LogicalRecordBytes = 999
				if hunter.Stats.EventLossStatus.Producer.Delivery != nil {
					hunter.Stats.EventLossStatus.Producer.Delivery.CounterEpoch = "mutated response"
				}
			}
		}
	}
	check(nil)
	for _, delivery := range []*management.EventDeliveryCounters{nil, {}, {Version: 1, CounterEpoch: "delivery-zero"}, {Version: 2, CounterEpoch: "future", BatchSendAttempts: 71}, {Version: 1, CounterEpoch: "delivery-max", BatchSendAttempts: math.MaxUint64, EventProductSendAttempts: math.MaxUint64, RepeatBatchSendAttempts: math.MaxUint64, RepeatEventProductSendAttempts: math.MaxUint64, UnclassifiedBatchSendAttempts: math.MaxUint64, UnclassifiedEventProductSendAttempts: math.MaxUint64, AcknowledgedBatches: math.MaxUint64, AcknowledgedEventProducts: math.MaxUint64, AckControls: math.MaxUint64, DuplicateAckControls: math.MaxUint64, NonadvancingAckControls: math.MaxUint64, IndependentLossReportAttempts: math.MaxUint64, IndependentLossReportSuccesses: math.MaxUint64, CountersSaturated: true}} {
		current = &management.EventLossStatus{Version: 1, SourceNodeId: "edge", Producer: &management.EventLossProducerStatus{ProducerSessionId: "producer", Delivery: delivery, Spool: &management.EventLossSpoolStatus{Available: true, RetentionAvailable: true, RetentionVersion: 1, LogicalRecordBytes: math.MaxUint64, PhysicalRecordBytes: math.MaxUint64, PendingRecords: math.MaxUint64, OldestAgeState: "known", OldestAgeNs: math.MaxInt64}}}
		wire := collector.ToProto(0)
		require.Equal(t, wire.CounterEpoch, wire.EventLossStatus.CollectorEpoch)
		if delivery != nil && delivery.CounterEpoch != "" {
			require.NotEqual(t, delivery.CounterEpoch, wire.CounterEpoch, "delivery epoch cannot borrow the source collector lifetime")
		}
		expected := proto.Clone(wire.EventLossStatus).(*management.EventLossStatus)
		send(wire)
		check(expected)
		current.Producer.Spool.LogicalRecordBytes = 123
		if delivery != nil {
			delivery.CounterEpoch = "mutated provider"
		}
		wire.EventLossStatus.Producer.Spool.PendingRecords = 321
		check(expected)
		direct, err := p.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		direct.Hunters[0].Stats.EventLossStatus.Producer.Spool.PhysicalRecordBytes = 777
		check(expected)
		send(nil)
		check(expected)
	}
	send(&management.HunterStats{})
	check(nil)
	current = &management.EventLossStatus{Version: 1, CollectorEpoch: "replacement", Producer: &management.EventLossProducerStatus{Delivery: &management.EventDeliveryCounters{Version: 1, CounterEpoch: "fresh-delivery"}, Spool: &management.EventLossSpoolStatus{Available: true, RetentionAvailable: true, RetentionVersion: 1, OldestAgeState: "empty"}}}
	wire := collector.ToProto(0)
	send(wire)
	check(wire.EventLossStatus)
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version})
	require.NoError(t, err)
	check(nil)
}
