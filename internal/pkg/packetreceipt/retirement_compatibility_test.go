package packetreceipt

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestRetirementTelemetryLegacyCustodyRoundTripPreservesCanonicalDigest(t *testing.T) {
	// Model the prior peer's real schema by removing the additive optional
	// telemetry fields and their synthetic oneofs. Its reader must retain unknown bytes, rather
	// than reinterpret their absence as a measured zero or rewrite a retained batch.
	descriptor := protodesc.ToFileDescriptorProto(data.File_data_proto)
	for _, message := range descriptor.MessageType {
		if message.GetName() != "BatchStats" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetName() != "retirement_discards" && field.GetName() != "batch_queue_refused_packet_products" && field.GetName() != "counter_epoch" && field.GetName() != "counters_saturated" {
				fields = append(fields, field)
			}
		}
		require.Len(t, message.OneofDecl, 3)
		require.Equal(t, "_retirement_discards", message.OneofDecl[0].GetName())
		require.Equal(t, "_batch_queue_refused_packet_products", message.OneofDecl[1].GetName())
		message.Field, message.OneofDecl = fields, nil
	}
	legacy, err := protodesc.NewFile(descriptor, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 1, Stats: &data.BatchStats{Dropped: 10, BatchChannelDrops: 10, RetirementDiscards: count, BatchQueueRefusedPacketProducts: count}}
		if count != nil {
			batch.Stats.Dropped += *count // retirement is separate; queue refusals are already in the legacy aggregate
		}
		digest, err := BatchDigest(batch)
		require.NoError(t, err)
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
		require.NoError(t, proto.Unmarshal(wire, older))
		olderStats := older.Get(older.Descriptor().Fields().ByName("stats")).Message()
		require.Nil(t, olderStats.Descriptor().Fields().ByName("retirement_discards"))
		require.Nil(t, olderStats.Descriptor().Fields().ByName("batch_queue_refused_packet_products"))
		require.Equal(t, count != nil, len(olderStats.GetUnknown()) > 0)
		retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, retained, "legacy custody preserves the exact new optional field bytes")
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(retained, restored))
		restoredDigest, err := BatchDigest(restored)
		require.NoError(t, err)
		require.Equal(t, digest, restoredDigest)
		require.Equal(t, count, restored.Stats.RetirementDiscards)
		require.Equal(t, count, restored.Stats.BatchQueueRefusedPacketProducts)
	}
}
