package statusclient

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestRawPacketDeliveryWireAndJSONAvailability(t *testing.T) {
	for _, delivery := range []*management.RawPacketDeliveryCounters{
		nil,
		{Epoch: "process-zero"},
		{Epoch: "process-counters", BatchSendAttempts: 10, PacketProductSendAttempts: 30, RepeatBatchSendAttempts: 2, RepeatPacketProductSendAttempts: 6, AcknowledgedBatches: 8, AcknowledgedPacketProducts: 24, ExactDuplicateBatchReceipts: 3, ExactDuplicateLossReceipts: 4, LossSendAttempts: 7, AcknowledgedLossReceipts: 5, Saturated: true, UnclassifiedBatchSendAttempts: 1, UnclassifiedPacketProductSendAttempts: 3},
	} {
		original := &management.RawPacketStatus{Delivery: delivery}
		wire, err := proto.Marshal(original)
		require.NoError(t, err)
		var decoded management.RawPacketStatus
		require.NoError(t, proto.Unmarshal(wire, &decoded))
		require.True(t, proto.Equal(original, &decoded))
		encoded, err := HunterToJSON(&management.ConnectedHunter{Stats: &management.HunterStats{RawPackets: &decoded}}, false)
		require.NoError(t, err)
		var output struct {
			Stats struct {
				Raw map[string]json.RawMessage `json:"raw_packets"`
			} `json:"stats"`
		}
		require.NoError(t, json.Unmarshal(encoded, &output))
		if delivery == nil {
			require.NotContains(t, output.Stats.Raw, "delivery")
			continue
		}
		require.Contains(t, output.Stats.Raw, "delivery")
		var public management.RawPacketDeliveryCounters
		require.NoError(t, json.Unmarshal(output.Stats.Raw["delivery"], &public))
		require.True(t, proto.Equal(delivery, &public))
		decoded.Delivery.Epoch = "changed"
		require.NotEqual(t, delivery.Epoch, decoded.Delivery.Epoch)
	}
	fields := (&management.RawPacketDeliveryCounters{}).ProtoReflect().Descriptor().Fields()
	for name, number := range map[string]int{"epoch": 1, "batch_send_attempts": 2, "packet_product_send_attempts": 3, "repeat_batch_send_attempts": 4, "repeat_packet_product_send_attempts": 5, "acknowledged_batches": 6, "acknowledged_packet_products": 7, "exact_duplicate_batch_receipts": 8, "exact_duplicate_loss_receipts": 9, "loss_send_attempts": 10, "acknowledged_loss_receipts": 11, "saturated": 12, "unclassified_batch_send_attempts": 13, "unclassified_packet_product_send_attempts": 14} {
		require.EqualValues(t, number, fields.ByName(protoreflect.Name(name)).Number())
	}
	require.EqualValues(t, 21, (&management.RawPacketStatus{}).ProtoReflect().Descriptor().Fields().ByName("delivery").Number())
}
