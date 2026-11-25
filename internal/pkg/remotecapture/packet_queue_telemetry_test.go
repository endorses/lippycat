package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestPacketQueueRemoteConversionKeepsPresenceAndDetaches(t *testing.T) {
	client := &Client{addr: "processor.test:55555"}
	for _, value := range []*data.PacketQueueTelemetry{{Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-capture"}, HoldingsAvailable: proto.Bool(true), Holdings: []*data.PacketHoldingObservation{{Kind: 2, OwnerEpoch: "registry", ActiveOwners: 1, Available: true, PacketProducts: 3, BatchSlots: 1, BatchCapacity: proto.Uint64(1)}}}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "held-empty"}, HoldingsAvailable: proto.Bool(true)}, {Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "metadata-capture"}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "metadata-pool", ReservedBytes: 12, ByteLimit: 100, BackingBytes: 3, CreditBytes: 2, MetadataBytes: proto.Uint64(7)}}, nil, {}, {Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "zero"}}, {Version: 99, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "future", Len: 7, Capacity: 9}}} {
		got := client.convertToHunterInfo(&management.ConnectedHunter{Stats: &management.HunterStats{PacketQueues: value}})
		if value == nil {
			require.Nil(t, got.PacketQueues)
			continue
		}
		require.NotNil(t, got.PacketQueues)
		require.Equal(t, value.Version, got.PacketQueues.Version)
		value.Version = 71
		require.NotEqual(t, uint32(71), got.PacketQueues.Version)
		if value.BatchQueue != nil {
			value.BatchQueue.Len = 99
			require.EqualValues(t, 7, got.PacketQueues.BatchQueue.Len)
		}
	}
	require.Nil(t, client.convertToHunterInfo(&management.ConnectedHunter{}).PacketQueues)
}
