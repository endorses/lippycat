package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketQueueJSONPreservesVersionPresenceAndDetachedKnownFields(t *testing.T) {
	for _, value := range []*data.PacketQueueTelemetry{{Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-capture"}, HoldingsAvailable: proto.Bool(true), Holdings: []*data.PacketHoldingObservation{{Kind: 2, OwnerEpoch: "registry", ActiveOwners: 1, Available: true, PacketProducts: 3, BatchSlots: 1, BatchCapacity: proto.Uint64(1)}}}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-empty"}, HoldingsAvailable: proto.Bool(true)}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "metadata-capture"}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "metadata-pool", ReservedBytes: 12, ByteLimit: 100, BackingBytes: 3, CreditBytes: 2, MetadataBytes: proto.Uint64(7)}}, nil, {}, {Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "empty"}}, {Version: 99, Capture: &data.CapturePacketQueues{OwnerEpoch: "future", RegularLen: math.MaxUint64}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ReservedBytes: 11, RegularReservedBytes: 7}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "forward", ReservedBytes: 11, BackingBytes: 7, CreditBytes: 4}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batch", Len: 3, Capacity: 5}}} {
		if value != nil {
			value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 7})
		}
		wire := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CounterEpoch: "source", PacketQueues: value}}
		projected := hunterToJSON(wire)
		want := packetqueuetelemetry.Clone(value)
		require.True(t, proto.Equal(want, projected.Stats.PacketQueues))
		for _, pretty := range []bool{false, true} {
			raw, err := HunterToJSON(wire, pretty)
			require.NoError(t, err)
			var parsed struct {
				Stats struct {
					PacketQueues *data.PacketQueueTelemetry `json:"packet_queues"`
				} `json:"stats"`
			}
			require.NoError(t, json.Unmarshal(raw, &parsed))
			require.True(t, proto.Equal(want, parsed.Stats.PacketQueues))
			if value == nil {
				require.NotContains(t, string(raw), "packet_queues")
			}
		}
		if value != nil {
			value.Version = 73
			require.NotEqual(t, uint32(73), projected.Stats.PacketQueues.Version)
			if value.Capture != nil {
				value.Capture.OwnerEpoch = "mutated"
				require.NotEqual(t, "mutated", projected.Stats.PacketQueues.Capture.OwnerEpoch)
			}
		}
	}
}
