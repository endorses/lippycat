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
	// Model the prior peer's real schema by removing only the additive optional
	// field and its synthetic oneof. Its reader must retain unknown bytes, rather
	// than reinterpret their absence as a measured zero or rewrite a retained batch.
	descriptor := protodesc.ToFileDescriptorProto(data.File_data_proto)
	for _, message := range descriptor.MessageType {
		if message.GetName() != "BatchStats" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetName() != "retirement_discards" {
				fields = append(fields, field)
			}
		}
		require.Len(t, message.OneofDecl, 1)
		require.Equal(t, "_retirement_discards", message.OneofDecl[0].GetName())
		message.Field, message.OneofDecl = fields, nil
	}
	legacy, err := protodesc.NewFile(descriptor, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 1, Stats: &data.BatchStats{Dropped: 10, BatchChannelDrops: 3, RetirementDiscards: count}}
		digest, err := BatchDigest(batch)
		require.NoError(t, err)
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
		require.NoError(t, proto.Unmarshal(wire, older))
		olderStats := older.Get(older.Descriptor().Fields().ByName("stats")).Message()
		require.Nil(t, olderStats.Descriptor().Fields().ByName("retirement_discards"))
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
	}
}
