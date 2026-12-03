package packetreceipt

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestQueuedBoundaryRefusalLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "queued_boundary_refused_packet_products")
	legacyBatch := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "queued-boundary-stage-authority")
	for _, epoch := range []string{"source-a", "source-b"} {
		for _, saturated := range []bool{false, true} {
			for _, test := range []struct {
				name  string
				count *uint64
			}{
				{"absent", nil}, {"zero", proto.Uint64(0)}, {"saturated", proto.Uint64(math.MaxUint64)},
			} {
				t.Run(fmt.Sprintf("%s/%s/saturated-%t", epoch, test.name, saturated), func(t *testing.T) {
					message := custodyTestMessage(4)
					message.Batch.Stats = &data.BatchStats{
						TotalCaptured: 17, Dropped: 9, BatchChannelDrops: 7,
						CounterEpoch: epoch, CountersSaturated: proto.Bool(saturated),
						QueueGaugesAvailable: proto.Bool(false), BufferUsageAvailable: proto.Bool(false),
						BatchQueueRefusedPacketProducts:             proto.Uint64(0),
						ObservedCaptureBoundaryRefusedAttempts:      proto.Uint64(0),
						QueuedBoundaryRefusedPacketProducts:         test.count,
						SelectionRevalidationRejectedPacketProducts: proto.Uint64(5),
						SendErrorPacketProducts:                     proto.Uint64(7),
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
					require.Nil(t, stats.Descriptor().Fields().ByNumber(26))
					require.NotNil(t, stats.Descriptor().Fields().ByNumber(24))
					require.NotNil(t, stats.Descriptor().Fields().ByNumber(25))
					require.NotNil(t, stats.Descriptor().Fields().ByNumber(23), "prior stage remains known to this exact older reader")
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
					unknown.Stats.QueuedBoundaryRefusedPacketProducts = nil
					unknown.Stats.ProtoReflect().SetUnknown(append([]byte(nil), stats.GetUnknown()...))
					unknownWire, err := proto.MarshalOptions{Deterministic: true}.Marshal(unknown)
					require.NoError(t, err)
					require.Equal(t, wire, unknownWire, "older retained diagnostics preserve exact custody bytes")
					require.NoError(t, validateBatchWire(unknownWire, len(unknownWire)))
					require.NoError(t, verifier.Verify(receipt, message.Identity, unknown))
					// A receipt authenticates the immutable original snapshot. Later
					// sampling cannot retrofit even an absent-to-measured-zero change.
					altered := proto.Clone(message.Batch).(*data.PacketBatch)
					if test.count == nil {
						altered.Stats.QueuedBoundaryRefusedPacketProducts = proto.Uint64(0)
					} else {
						altered.Stats.QueuedBoundaryRefusedPacketProducts = nil
					}
					require.Error(t, verifier.Verify(receipt, message.Identity, altered))
					altered = proto.Clone(message.Batch).(*data.PacketBatch)
					replacement := uint64(1)
					if test.count != nil && *test.count != 0 {
						replacement = 0
					}
					altered.Stats.QueuedBoundaryRefusedPacketProducts = proto.Uint64(replacement)
					require.Error(t, verifier.Verify(receipt, message.Identity, altered))

				})
			}
		}
	}
}

func TestPrequeueRefusalLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "prequeue_boundary_refused_packet_products")
	signer, verifier := receiptAuthority(t, "prequeue-boundary-stage-authority")
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{
			CounterEpoch: "source", CountersSaturated: proto.Bool(count != nil && *count == math.MaxUint64),
			QueuedBoundaryRefusedPacketProducts: proto.Uint64(5), PrequeueBoundaryRefusedPacketProducts: count,
		}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
		require.NoError(t, proto.Unmarshal(wire, older))
		replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replayed)
		require.NoError(t, signedwire.Validate(replayed, older.Descriptor()))
		require.NoError(t, validateBatchWire(replayed, len(replayed)))
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replayed, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		require.Equal(t, count, restored.Stats.PrequeueBoundaryRefusedPacketProducts)
		restored.Stats.PrequeueBoundaryRefusedPacketProducts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
	}
}

func TestForwardingMetadataEncodingLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "forwarding_metadata_encoding_error_packet_products").Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "metadata-encoding-authority")
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{
			CounterEpoch: "source", ForwardingMetadataEncodingErrorPacketProducts: count,
			ForwardingMetadataRefusedPacketProducts: proto.Uint64(2),
		}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy)
		require.NoError(t, proto.Unmarshal(wire, older))
		require.Equal(t, count != nil, len(older.Get(legacy.Fields().ByName("stats")).Message().GetUnknown()) != 0)
		replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replayed)
		require.NoError(t, signedwire.Validate(replayed, legacy))
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replayed, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		require.Equal(t, count, restored.Stats.ForwardingMetadataEncodingErrorPacketProducts)
	}
}

func TestNativePublicationLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "native_original_conversion_failed_attempts", "native_sip_metadata_retention_refused_packet_products", "application_filter_rejected_packet_products").Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "native-conversion-authority")
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{
			CounterEpoch: "native-run", NativeOriginalConversionFailedAttempts: count,
			NativeSipMetadataRetentionRefusedPacketProducts: count,
			ApplicationFilterRejectedPacketProducts:         count,
			ForwardingMetadataEncodingErrorPacketProducts:   proto.Uint64(2),
		}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy)
		require.NoError(t, proto.Unmarshal(wire, older))
		require.Equal(t, count != nil, len(older.Get(legacy.Fields().ByName("stats")).Message().GetUnknown()) != 0)
		replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replayed)
		require.NoError(t, signedwire.Validate(replayed, legacy))
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replayed, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		require.Equal(t, count, restored.Stats.NativeOriginalConversionFailedAttempts)
		require.Equal(t, count, restored.Stats.NativeSipMetadataRetentionRefusedPacketProducts)
		require.Equal(t, count, restored.Stats.ApplicationFilterRejectedPacketProducts)
		restored.Stats.ApplicationFilterRejectedPacketProducts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
		restored.Stats.ApplicationFilterRejectedPacketProducts = count
		restored.Stats.NativeSipMetadataRetentionRefusedPacketProducts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
		restored.Stats.NativeSipMetadataRetentionRefusedPacketProducts = count
		restored.Stats.NativeOriginalConversionFailedAttempts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
	}
}
func TestCaptureQueueGateLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "capture_queue_destination_refused_packet_products", "capture_queue_shutdown_refused_packet_products").Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "capture-gate-authority")
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		message := custodyTestMessage(4)
		message.Batch.Stats = &data.BatchStats{
			CounterEpoch: "capture-run", CaptureQueueDestinationRefusedPacketProducts: count, CaptureQueueShutdownRefusedPacketProducts: count,
			ForwardingMetadataEncodingErrorPacketProducts: proto.Uint64(2),
		}
		digest, err := BatchDigest(message.Batch)
		require.NoError(t, err)
		receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
		require.NoError(t, signer.Sign(receipt))
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(legacy)
		require.NoError(t, proto.Unmarshal(wire, older))
		require.Equal(t, count != nil, len(older.Get(legacy.Fields().ByName("stats")).Message().GetUnknown()) != 0)
		replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
		require.NoError(t, err)
		require.Equal(t, wire, replayed)
		require.NoError(t, signedwire.Validate(replayed, legacy))
		restored := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(replayed, restored))
		require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
		require.Equal(t, count, restored.Stats.CaptureQueueDestinationRefusedPacketProducts)
		require.Equal(t, count, restored.Stats.CaptureQueueShutdownRefusedPacketProducts)
		restored.Stats.CaptureQueueShutdownRefusedPacketProducts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
		restored.Stats.CaptureQueueShutdownRefusedPacketProducts = count
		restored.Stats.CaptureQueueDestinationRefusedPacketProducts = proto.Uint64(1)
		require.Error(t, verifier.Verify(receipt, message.Identity, restored))
	}
}
