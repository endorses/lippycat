package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTerminalReceiverJSONRequiresProcessorScopeVersionAndEpoch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		receiver  *management.RawPacketReceiverCounters
		available bool
	}{
		{"legacy", nil, false},
		{"unknown version", &management.RawPacketReceiverCounters{Version: 2, CounterEpoch: "other"}, false},
		{"missing epoch", &management.RawPacketReceiverCounters{Version: 1, CheckpointedPacketProducts: 4}, false},
		{"older counter snapshot", &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "older"}, true},
		{"measured zero", &management.RawPacketReceiverCounters{
			Version: 1, CounterEpoch: "fresh", CommittedPacketProducts: proto.Uint64(0), CommittedSaturated: proto.Bool(false),
		}, true},
		{"measured", &management.RawPacketReceiverCounters{
			Version: 1, CounterEpoch: "terminal", CheckpointedPacketProducts: ^uint64(0), CheckpointedSaturated: true,
			DuplicatePacketProducts: 7, LatePacketObservations: 3, CommittedPacketProducts: proto.Uint64(^uint64(0)), CommittedSaturated: proto.Bool(true),
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &management.RawPacketStatus{
				Profile: "reliable", Replayed: 31, Duplicates: 11, Late: 5, Receiver: tc.receiver,
				SpoolLosses: &management.RawPacketSpoolLossCounters{Version: 1, CounterEpoch: "sender-store", ExpiredPacketProducts: 11},
				Delivery:    &management.RawPacketDeliveryCounters{Epoch: "sender", AcknowledgedPacketProducts: 13},
			}
			bytes, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{RawPackets: raw}}, false)
			require.NoError(t, err)
			var output struct {
				Raw map[string]json.RawMessage `json:"raw_packets"`
			}
			require.NoError(t, json.Unmarshal(bytes, &output))
			require.NotContains(t, output.Raw, "spool_losses", "processor receiver cannot report the sender spool")
			require.JSONEq(t, `{"epoch":"sender","acknowledged_packet_products":13}`, string(output.Raw["delivery"]))
			require.Equal(t, "31", string(output.Raw["replayed"]))
			require.Equal(t, "11", string(output.Raw["duplicates"]))
			require.Equal(t, "5", string(output.Raw["late"]))
			if tc.available {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(output.Raw["receiver"], &fields))
				if tc.receiver.CommittedPacketProducts == nil {
					require.Len(t, fields, 8)
					require.NotContains(t, fields, "committed_packet_products")
					require.NotContains(t, fields, "committed_saturated")
				} else {
					require.Len(t, fields, 10)
					require.Contains(t, fields, "committed_packet_products")
					require.Contains(t, fields, "committed_saturated")
					receiver := processorRawPacketStatusToJSON(raw).Receiver
					require.NotSame(t, tc.receiver.CommittedPacketProducts, receiver.CommittedPacketProducts)
					require.NotSame(t, tc.receiver.CommittedSaturated, receiver.CommittedSaturated)
				}
				var projected RawPacketReceiverJSON
				require.NoError(t, json.Unmarshal(output.Raw["receiver"], &projected))
				require.Equal(t, tc.receiver.CounterEpoch, projected.CounterEpoch)
				require.Equal(t, uint32(1), projected.Version)
				require.Equal(t, tc.receiver.CheckpointedPacketProducts, projected.CheckpointedPacketProducts)
				require.Equal(t, tc.receiver.DuplicatePacketProducts, projected.DuplicatePacketProducts)
				require.Equal(t, tc.receiver.LatePacketObservations, projected.LatePacketObservations)
				require.Equal(t, tc.receiver.CheckpointedSaturated, projected.CheckpointedSaturated)
				require.Equal(t, tc.receiver.DuplicatesSaturated, projected.DuplicatesSaturated)
				require.Equal(t, tc.receiver.LateSaturated, projected.LateSaturated)
				require.Equal(t, tc.receiver.CommittedPacketProducts, projected.CommittedPacketProducts)
				require.Equal(t, tc.receiver.CommittedSaturated, projected.CommittedSaturated)
			} else {
				require.NotContains(t, output.Raw, "receiver")
			}
			// Even an older processor forwarding foreign heartbeat fields cannot
			// present them as terminal receiver observations in a source view.
			h := hunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{RawPackets: raw}})
			require.Nil(t, h.Stats.RawPackets.Receiver)
			require.Equal(t, raw.Delivery.Epoch, h.Stats.RawPackets.Delivery.Epoch)
			h.Stats.RawPackets.Delivery.Epoch = "detached"
			require.Equal(t, "sender", raw.Delivery.Epoch)
			require.Same(t, tc.receiver, raw.Receiver)

			// A terminal descendant owns its own block even when the root or its
			// sources do not report receiver measurements.
			node := &management.ProcessorNode{ProcessorId: "terminal", RawPacketReceiver: tc.receiver}
			topology, err := TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{
				Hunters:              []*management.ConnectedHunter{{Stats: &management.HunterStats{RawPackets: raw}}},
				DownstreamProcessors: []*management.ProcessorNode{node},
			}}, false)
			require.NoError(t, err)
			var tree struct {
				Receiver map[string]json.RawMessage `json:"raw_packet_receiver"`
				Children []struct {
					Receiver map[string]json.RawMessage `json:"raw_packet_receiver"`
				} `json:"downstream_processors"`
			}
			require.NoError(t, json.Unmarshal(topology, &tree))
			require.Nil(t, tree.Receiver)
			require.Len(t, tree.Children, 1)
			if tc.available {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(output.Raw["receiver"], &fields))
				require.Equal(t, fields, tree.Children[0].Receiver)
				if tc.receiver.CommittedPacketProducts != nil {
					require.NotSame(t, tc.receiver.CommittedPacketProducts, processorNodeToJSON(node).RawPacketReceiver.CommittedPacketProducts)
				}
			} else {
				require.Nil(t, tree.Children[0].Receiver)
			}
		})
	}
}
