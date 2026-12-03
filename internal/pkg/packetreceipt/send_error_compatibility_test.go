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

func TestSendErrorLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "send_error_packet_products")
	legacyBatch := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "send-error-stage-authority")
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
						SendErrorPacketProducts:                     test.count,
						SelectionRevalidationRejectedPacketProducts: proto.Uint64(5),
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
					require.Nil(t, stats.Descriptor().Fields().ByNumber(23))
					require.NotNil(t, stats.Descriptor().Fields().ByNumber(22), "prior stage remains known to this exact older reader")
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
					unknown.Stats.SendErrorPacketProducts = nil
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
						altered.Stats.SendErrorPacketProducts = proto.Uint64(0)
					} else {
						altered.Stats.SendErrorPacketProducts = nil
					}
					require.Error(t, verifier.Verify(receipt, message.Identity, altered))
					altered = proto.Clone(message.Batch).(*data.PacketBatch)
					replacement := uint64(1)
					if test.count != nil && *test.count != 0 {
						replacement = 0
					}
					altered.Stats.SendErrorPacketProducts = proto.Uint64(replacement)
					require.Error(t, verifier.Verify(receipt, message.Identity, altered))

				})
			}
		}
	}
}

func TestBestEffortDropSnapshotsSurviveLegacySignedReplay(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "best_effort_no_stream_packet_products", "best_effort_encoding_error_packet_products", "best_effort_disk_replay_discarded_packet_products", "best_effort_disk_replay_discarded_unknown_records", "forwarding_payload_refused_packet_products", "forwarding_metadata_refused_packet_products")
	batchDescriptor := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "pre-send-drops")
	message := custodyTestMessage(4)
	message.Batch.Stats = &data.BatchStats{
		CounterEpoch: "source", BatchChannelDrops: math.MaxUint64, CountersSaturated: proto.Bool(true),
		ForwardingRepresentationRefusedPacketProducts: proto.Uint64(1),
		BestEffortNoStreamPacketProducts:              proto.Uint64(0), BestEffortEncodingErrorPacketProducts: proto.Uint64(math.MaxUint64),
		BestEffortDiskReplayDiscardedPacketProducts: proto.Uint64(math.MaxUint64), BestEffortDiskReplayDiscardedUnknownRecords: proto.Uint64(0),
		ForwardingPayloadRefusedPacketProducts: proto.Uint64(0), ForwardingMetadataRefusedPacketProducts: proto.Uint64(7),
	}
	digest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))

	encoding := proto.MarshalOptions{Deterministic: true}
	wire, err := encoding.Marshal(message.Batch)
	require.NoError(t, err)
	older := dynamicpb.NewMessage(batchDescriptor)
	require.NoError(t, proto.Unmarshal(wire, older))
	replayed, err := encoding.Marshal(older)
	require.NoError(t, err)
	require.Equal(t, wire, replayed)
	require.NoError(t, signedwire.Validate(replayed, batchDescriptor))
	restored := &data.PacketBatch{}
	require.NoError(t, proto.Unmarshal(replayed, restored))
	require.True(t, proto.Equal(message.Batch, restored))
	require.NoError(t, verifier.Verify(receipt, message.Identity, restored))

	changed := proto.Clone(restored).(*data.PacketBatch)
	changed.Stats.BestEffortNoStreamPacketProducts = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(restored).(*data.PacketBatch)
	changed.Stats.ForwardingMetadataRefusedPacketProducts = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(restored).(*data.PacketBatch)
	changed.Stats.ForwardingPayloadRefusedPacketProducts = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(restored).(*data.PacketBatch)
	changed.Stats.BestEffortDiskReplayDiscardedPacketProducts = proto.Uint64(1)
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(restored).(*data.PacketBatch)
	changed.Stats.BestEffortDiskReplayDiscardedUnknownRecords = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	restored.Stats.BestEffortEncodingErrorPacketProducts = proto.Uint64(0)
	require.Error(t, verifier.Verify(receipt, message.Identity, restored))
}

func TestDiskRetirementDiscardsSurviveLegacySignedReplay(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "packet_analysis_lost_original_records", "dns_analysis_lost_original_records", "best_effort_disk_capacity_refused_packet_products", "best_effort_disk_write_failed_packet_products", "best_effort_disk_shutdown_discarded_unknown_records", "best_effort_disk_retirement_discarded_unknown_records")
	signer, verifier := receiptAuthority(t, "disk-retirement")
	message := custodyTestMessage(4)
	message.Batch.Stats = &data.BatchStats{
		CounterEpoch: "source", CountersSaturated: proto.Bool(true),
		BestEffortDiskReplayDiscardedUnknownRecords:     proto.Uint64(8),
		BestEffortDiskWriteFailedPacketProducts:         proto.Uint64(0),
		BestEffortDiskCapacityRefusedPacketProducts:     proto.Uint64(2),
		DnsAnalysisLostOriginalRecords:                  proto.Uint64(3),
		PacketAnalysisLostOriginalRecords:               proto.Uint64(3),
		BestEffortDiskShutdownDiscardedUnknownRecords:   proto.Uint64(0),
		BestEffortDiskRetirementDiscardedUnknownRecords: proto.Uint64(math.MaxUint64),
	}
	digest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))
	encoding := proto.MarshalOptions{Deterministic: true}
	wire, err := encoding.Marshal(message.Batch)
	require.NoError(t, err)
	older := dynamicpb.NewMessage(legacy.Messages().ByName("PacketBatch"))
	require.NoError(t, proto.Unmarshal(wire, older))
	replayed, err := encoding.Marshal(older)
	require.NoError(t, err)
	require.Equal(t, wire, replayed)
	require.NoError(t, signedwire.Validate(replayed, older.Descriptor()))
	var restored data.PacketBatch
	require.NoError(t, proto.Unmarshal(replayed, &restored))
	require.NoError(t, verifier.Verify(receipt, message.Identity, &restored))
	changed := proto.Clone(&restored).(*data.PacketBatch)
	changed.Stats.DnsAnalysisLostOriginalRecords = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(&restored).(*data.PacketBatch)
	changed.Stats.PacketAnalysisLostOriginalRecords = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(&restored).(*data.PacketBatch)
	changed.Stats.BestEffortDiskCapacityRefusedPacketProducts = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(&restored).(*data.PacketBatch)
	changed.Stats.BestEffortDiskWriteFailedPacketProducts = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	changed = proto.Clone(&restored).(*data.PacketBatch)
	changed.Stats.BestEffortDiskShutdownDiscardedUnknownRecords = nil
	require.Error(t, verifier.Verify(receipt, message.Identity, changed))
	restored.Stats.BestEffortDiskRetirementDiscardedUnknownRecords = proto.Uint64(1)
	require.Error(t, verifier.Verify(receipt, message.Identity, &restored))
}
