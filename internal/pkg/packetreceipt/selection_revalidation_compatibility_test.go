package packetreceipt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestSelectionRevalidationLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "selection_revalidation_rejected_packet_products")
	legacyBatch := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "selection-stage-authority")
	for _, test := range []struct {
		name  string
		count *uint64
	}{
		{"absent", nil}, {"zero", proto.Uint64(0)}, {"saturated", proto.Uint64(math.MaxUint64)},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := custodyTestMessage(4)
			message.Batch.Stats = &data.BatchStats{
				TotalCaptured: 17, Dropped: 9, BatchChannelDrops: 7,
				CounterEpoch: "source", CountersSaturated: proto.Bool(true),
				QueueGaugesAvailable: proto.Bool(false), BufferUsageAvailable: proto.Bool(false),
				BatchQueueRefusedPacketProducts:             proto.Uint64(0),
				SelectionRevalidationRejectedPacketProducts: test.count,
			}
			digest, err := BatchDigest(message.Batch)
			require.NoError(t, err)
			receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: message.Batch.Sequence, ContentSha256: digest}
			require.NoError(t, signer.Sign(receipt))
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
			require.NoError(t, err)
			older := dynamicpb.NewMessage(legacyBatch)
			require.NoError(t, proto.Unmarshal(wire, older))
			stats := older.Get(legacyBatch.Fields().ByName("stats")).Message()
			require.Nil(t, stats.Descriptor().Fields().ByNumber(22))
			require.Equal(t, test.count != nil, len(stats.GetUnknown()) > 0)
			replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, replayed)
			budget := min(len(replayed), 65536)
			require.NoError(t, scanProto(replayed, legacyBatch, &budget, 0))
			require.NoError(t, signedwire.Validate(replayed, legacyBatch))
			require.NoError(t, validateBatchWire(replayed, len(replayed)))
			restored := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(replayed, restored))
			require.True(t, proto.Equal(message.Batch, restored))
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored))

			unknown := proto.Clone(message.Batch).(*data.PacketBatch)
			unknown.Stats.SelectionRevalidationRejectedPacketProducts = nil
			unknown.Stats.ProtoReflect().SetUnknown(append([]byte(nil), stats.GetUnknown()...))
			unknownWire, err := proto.MarshalOptions{Deterministic: true}.Marshal(unknown)
			require.NoError(t, err)
			require.Equal(t, wire, unknownWire, "older retained diagnostics preserve exact custody bytes")
			require.NoError(t, validateBatchWire(unknownWire, len(unknownWire)))
			require.NoError(t, verifier.Verify(receipt, message.Identity, unknown))
		})
	}
}
