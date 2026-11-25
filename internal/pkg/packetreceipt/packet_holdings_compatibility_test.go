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

func TestPacketHoldingsExactLegacySignedCompatibility(t *testing.T) {
	fd := protodesc.ToFileDescriptorProto(data.File_data_proto)
	for _, message := range fd.MessageType {
		if message.GetName() == "PacketQueueTelemetry" {
			require.EqualValues(t, 7, message.Field[len(message.Field)-1].GetNumber())
			message.Field = message.Field[:5]
			message.OneofDecl = nil
		}
	}
	legacy, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	require.NoError(t, err)
	descriptor := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "holdings-authority")
	for _, available := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		message := custodyTestMessage(4)
		queues := &data.PacketQueueTelemetry{Version: 2, HoldingsAvailable: available}
		if available != nil && *available {
			queues.Holdings = []*data.PacketHoldingObservation{{Kind: 2, OwnerEpoch: "registry", ActiveOwners: 1, Available: true, PacketProducts: 2, BatchSlots: 1, BatchCapacity: proto.Uint64(1)}}
		}
		message.Batch.Stats = &data.BatchStats{CounterEpoch: "source", PacketQueues: queues}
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
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replay, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		if available == nil {
			restored.Stats.PacketQueues.HoldingsAvailable = proto.Bool(false)
		} else {
			restored.Stats.PacketQueues.HoldingsAvailable = proto.Bool(!*available)
		}
		require.Error(t, verifier.Verify(receipt, message.Identity, restored), "later diagnostics cannot replace authenticated sampling")
	}
}
