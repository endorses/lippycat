package packetreceipt

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestPacketQueueTelemetryLegacySignedCustodyCompatibility(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "packet_queues")
	legacyBatch := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "queue-observation-authority")
	for _, tc := range []struct {
		name   string
		queues *data.PacketQueueTelemetry
	}{
		{"absent", nil},
		{"no measured owners", &data.PacketQueueTelemetry{Version: 1}},
		{"measured zero", &data.PacketQueueTelemetry{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "buffer"}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ByteLimit: 1024, RegularByteLimit: 768}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", ByteLimit: 2048}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batches"}}},
		{"retained overlapping scopes", &data.PacketQueueTelemetry{Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "buffer", RegularLen: 1, RegularCapacity: 4, SipCapacity: 2, OutputCapacity: 4}, InputPayload: &data.CaptureInputPayloadReservation{OwnerEpoch: "input", ReservedBytes: 128, ByteLimit: 1024, RegularReservedBytes: 128, RegularByteLimit: 768}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", ReservedBytes: 192, BackingBytes: 128, CreditBytes: 64, ByteLimit: 2048, AllocationGroups: 1}, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "batches", Len: 1, Capacity: 8}}},
		{"version two metadata", &data.PacketQueueTelemetry{Version: 2, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", ReservedBytes: 7, MetadataBytes: proto.Uint64(7)}}},
		{"future version", &data.PacketQueueTelemetry{Version: 99, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "future", ReservedBytes: 3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := custodyTestMessage(4)
			message.Batch.Stats = &data.BatchStats{TotalCaptured: 17, CounterEpoch: "source", CountersSaturated: proto.Bool(false), ObservedCaptureBoundaryRefusedAttempts: proto.Uint64(0), PacketQueues: tc.queues}
			digest, err := BatchDigest(message.Batch)
			require.NoError(t, err)
			receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: message.Batch.Sequence, ContentSha256: digest}
			require.NoError(t, signer.Sign(receipt))
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
			require.NoError(t, err)
			older := dynamicpb.NewMessage(legacyBatch)
			require.NoError(t, proto.Unmarshal(wire, older))
			stats := older.Get(legacyBatch.Fields().ByName("stats")).Message()
			require.Nil(t, stats.Descriptor().Fields().ByNumber(25))
			require.NotNil(t, stats.Descriptor().Fields().ByNumber(24), "the preceding diagnostic remains known to this exact older reader")
			require.Equal(t, tc.queues != nil, len(stats.GetUnknown()) > 0)
			replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, replayed, "older retained readers must preserve authenticated diagnostic bytes")
			budget := min(len(replayed), 65536)
			require.NoError(t, scanProto(replayed, legacyBatch, &budget, 0))
			require.NoError(t, signedwire.Validate(replayed, legacyBatch))
			require.NoError(t, validateBatchWire(replayed, len(replayed)))
			restored := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(replayed, restored))
			require.True(t, proto.Equal(message.Batch, restored))
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored))

			unknown := proto.Clone(message.Batch).(*data.PacketBatch)
			unknown.Stats.PacketQueues = nil
			unknown.Stats.ProtoReflect().SetUnknown(append([]byte(nil), stats.GetUnknown()...))
			unknownWire, err := proto.MarshalOptions{Deterministic: true}.Marshal(unknown)
			require.NoError(t, err)
			require.Equal(t, wire, unknownWire)
			require.NoError(t, validateBatchWire(unknownWire, len(unknownWire)))
			require.NoError(t, verifier.Verify(receipt, message.Identity, unknown))

			altered := proto.Clone(message.Batch).(*data.PacketBatch)
			if tc.queues == nil {
				altered.Stats.PacketQueues = &data.PacketQueueTelemetry{Version: 1}
			} else {
				altered.Stats.PacketQueues = nil
			}
			require.Error(t, verifier.Verify(receipt, message.Identity, altered), "later sampling must never retrofit an authenticated batch")
		})
	}
}
