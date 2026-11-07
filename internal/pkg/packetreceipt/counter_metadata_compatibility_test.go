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

func TestCounterMetadataLegacyReplayPreservesBytesAndSignedCustodyDigest(t *testing.T) {
	descriptor := protodesc.ToFileDescriptorProto(data.File_data_proto)
	for _, message := range descriptor.MessageType {
		if message.GetName() != "BatchStats" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetNumber() != 17 && field.GetNumber() != 18 {
				fields = append(fields, field)
			}
		}
		require.Len(t, message.OneofDecl, 3)
		require.Equal(t, "_counters_saturated", message.OneofDecl[2].GetName())
		message.Field, message.OneofDecl = fields, message.OneofDecl[:2]
	}
	legacy, err := protodesc.NewFile(descriptor, protoregistry.GlobalFiles)
	require.NoError(t, err)
	signer, verifier := receiptAuthority(t, "central-authority")
	for _, epoch := range []string{"", "opaque-counter-lifetime"} {
		for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			message := custodyTestMessage(4)
			message.Batch.Stats = &data.BatchStats{CounterEpoch: epoch, CountersSaturated: saturated, RetirementDiscards: proto.Uint64(0)}
			digest, err := BatchDigest(message.Batch)
			require.NoError(t, err)
			receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: message.Batch.Sequence, ContentSha256: digest}
			require.NoError(t, signer.Sign(receipt))
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
			require.NoError(t, err)
			older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
			require.NoError(t, proto.Unmarshal(wire, older))
			olderStats := older.Get(older.Descriptor().Fields().ByName("stats")).Message()
			require.Nil(t, olderStats.Descriptor().Fields().ByName("counter_epoch"))
			require.Nil(t, olderStats.Descriptor().Fields().ByName("counters_saturated"))
			replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, replayed, "an older peer retains the exact unknown metadata bytes")
			restored := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(replayed, restored))
			require.Equal(t, epoch, restored.Stats.CounterEpoch)
			require.Equal(t, saturated, restored.Stats.CountersSaturated)
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored), "retained replay must still satisfy the original signed digest")
		}
	}
}
