package packetreceipt

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestCounterMetadataLegacyReplayPreservesBytesAndSignedCustodyDigest(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "counter_epoch", "counters_saturated", "capture_queue_retired_packet_products")
	signer, verifier := receiptAuthority(t, "central-authority")
	for _, epoch := range []string{"", "opaque-counter-lifetime"} {
		for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			message := custodyTestMessage(4)
			message.Batch.Stats = &data.BatchStats{CounterEpoch: epoch, CountersSaturated: saturated, RetirementDiscards: proto.Uint64(0), CaptureQueueRetiredPacketProducts: proto.Uint64(7)}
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
			require.Nil(t, olderStats.Descriptor().Fields().ByName("capture_queue_retired_packet_products"))
			replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, replayed, "an older peer retains the exact unknown metadata bytes")
			restored := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(replayed, restored))
			require.Equal(t, epoch, restored.Stats.CounterEpoch)
			require.Equal(t, saturated, restored.Stats.CountersSaturated)
			require.EqualValues(t, 7, restored.Stats.GetCaptureQueueRetiredPacketProducts())
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored), "retained replay must still satisfy the original signed digest")
		}
	}
}
