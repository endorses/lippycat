package packetreceipt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestCaptureQueueRetirementLegacyReplayPreservesSignedCustody(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "capture_queue_retired_packet_products")
	signer, verifier := receiptAuthority(t, "central-authority")
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7), proto.Uint64(math.MaxUint64)} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{Dropped: 10, BatchChannelDrops: 3, RetirementDiscards: proto.Uint64(7), BatchQueueRefusedPacketProducts: proto.Uint64(0), CounterEpoch: "retained-counter-epoch", CountersSaturated: proto.Bool(false), CaptureQueueRetiredPacketProducts: count}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
		require.NoError(t, proto.Unmarshal(wire, older))
		stats := older.Get(older.Descriptor().Fields().ByName("stats")).Message()
		require.Nil(t, stats.Descriptor().Fields().ByName("capture_queue_retired_packet_products"))
		require.Equal(t, count != nil, len(stats.GetUnknown()) > 0)
		// All three earlier optional measurements remain native fields with their
		// own presence; removing the new oneof must not disturb them.
		for _, name := range []string{"retirement_discards", "batch_queue_refused_packet_products", "counters_saturated"} {
			field := stats.Descriptor().Fields().ByName(protoreflect.Name(name))
			require.NotNil(t, field)
			require.True(t, field.HasOptionalKeyword())
			require.True(t, stats.Has(field))
			require.Equal(t, "_"+name, string(field.ContainingOneof().Name()))
		}
		replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replayed, "legacy custody retains exact optional telemetry bytes")
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replayed, restored))
		require.Equal(t, count, restored.Stats.CaptureQueueRetiredPacketProducts)
		require.EqualValues(t, 10, restored.Stats.Dropped)
		restoredDigest, err := BatchDigest(restored)
		require.NoError(t, err)
		require.Equal(t, digest, restoredDigest)
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
	}
}
