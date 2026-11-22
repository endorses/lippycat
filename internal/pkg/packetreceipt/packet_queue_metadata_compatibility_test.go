package packetreceipt

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"testing"
)

func TestPacketQueueMetadataExactLegacySignedCompatibility(t *testing.T) {
	fd := protodesc.ToFileDescriptorProto(data.File_data_proto)
	for _, m := range fd.MessageType {
		if m.GetName() == "ForwardingPayloadReservation" {
			require.EqualValues(t, 7, m.Field[len(m.Field)-1].GetNumber())
			m.Field = m.Field[:len(m.Field)-1]
			m.OneofDecl = nil
		}
	}
	legacy, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	require.NoError(t, err)
	descriptor := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "metadata-authority")
	for _, metadata := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{CounterEpoch: "source", PacketQueues: &data.PacketQueueTelemetry{Version: 2, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", MetadataBytes: metadata}}}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(descriptor)
		require.NoError(t, proto.Unmarshal(wire, older))
		replay, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replay)
		require.NoError(t, signedwire.Validate(replay, descriptor))
		budget := min(len(replay), 65536)
		require.NoError(t, scanProto(replay, descriptor, &budget, 0))
		require.NoError(t, validateBatchWire(replay, len(replay)))
		stats := older.Get(descriptor.Fields().ByName("stats")).Message()
		queues := stats.Get(stats.Descriptor().Fields().ByName("packet_queues")).Message()
		forwarding := queues.Get(queues.Descriptor().Fields().ByName("forwarding_payload")).Message()
		require.Nil(t, forwarding.Descriptor().Fields().ByNumber(7))
		require.NotNil(t, forwarding.Descriptor().Fields().ByNumber(6))
		unknown := proto.Clone(message.Batch).(*data.PacketBatch)
		unknown.Stats.PacketQueues.ForwardingPayload.MetadataBytes = nil
		unknown.Stats.PacketQueues.ForwardingPayload.ProtoReflect().SetUnknown(append([]byte(nil), forwarding.GetUnknown()...))
		unknownWire, err := proto.MarshalOptions{Deterministic: true}.Marshal(unknown)
		require.NoError(t, err)
		require.Equal(t, wire, unknownWire)
		require.NoError(t, verifier.Verify(receipt, message.Identity, unknown))
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replay, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		if metadata == nil {
			restored.Stats.PacketQueues.ForwardingPayload.MetadataBytes = proto.Uint64(0)
		} else {
			restored.Stats.PacketQueues.ForwardingPayload.MetadataBytes = nil
		}
		require.Error(t, verifier.Verify(receipt, message.Identity, restored), "diagnostic presence is authenticated and cannot be retrofitted")
	}
}
