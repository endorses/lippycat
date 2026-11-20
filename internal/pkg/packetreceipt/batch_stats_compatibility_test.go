package packetreceipt

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestBatchStatsAvailabilityLegacyCustodyCompatibility(t *testing.T) {
	// This clones File_data_proto, removing only fields 20/21 and their
	// synthetic oneofs. The remaining optional fields retain their memberships.
	legacy := legacyStatsDescriptor(t, "queue_gauges_available", "buffer_usage_available")
	legacyBatch := legacy.Messages().ByName("PacketBatch")
	signer, verifier := receiptAuthority(t, "central-authority")
	availability := []*bool{nil, proto.Bool(false), proto.Bool(true)}
	for queueIndex, queues := range availability {
		for usageIndex, usage := range availability {
			t.Run(fmt.Sprintf("queues%d/usage%d", queueIndex, usageIndex), func(t *testing.T) {
				message := custodyTestMessage(4)
				message.Batch.Stats = &data.BatchStats{
					TotalCaptured: 99, FilteredMatched: 7, Dropped: 10, BufferUsage: 50,
					CaptureBufferRegularLen: 1, CaptureBufferRegularCapacity: 2,
					BatchChannelDrops: 3, RetirementDiscards: proto.Uint64(0),
					BatchQueueRefusedPacketProducts: proto.Uint64(7),
					CounterEpoch:                    "source-counter-lifetime", CountersSaturated: proto.Bool(false),
					CaptureQueueRetiredPacketProducts: proto.Uint64(math.MaxUint64),
					QueueGaugesAvailable:              queues, BufferUsageAvailable: usage,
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
				require.Nil(t, stats.Descriptor().Fields().ByNumber(20))
				require.Nil(t, stats.Descriptor().Fields().ByNumber(21))
				require.Equal(t, queues != nil || usage != nil, len(stats.GetUnknown()) > 0)
				for _, name := range []protoreflect.Name{"retirement_discards", "batch_queue_refused_packet_products", "counters_saturated", "capture_queue_retired_packet_products"} {
					field := stats.Descriptor().Fields().ByName(name)
					require.NotNil(t, field)
					require.True(t, stats.Has(field), "existing optional zero/false values retain presence")
					require.Equal(t, "_"+string(name), string(field.ContainingOneof().Name()))
				}
				replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, replayed, "older peers preserve the exact diagnostic bytes")

				// Exercise the old descriptor's actual bounds walk and protected
				// envelope validator; neither closes ordinary BatchStats extensions.
				budget := min(len(replayed), 65536)
				require.NoError(t, scanProto(replayed, legacyBatch, &budget, 0))
				require.NoError(t, signedwire.Validate(replayed, legacyBatch))
				require.NoError(t, validateBatchWire(replayed, len(replayed)))

				restored := &data.PacketBatch{}
				require.NoError(t, proto.Unmarshal(replayed, restored))
				require.True(t, proto.Equal(message.Batch, restored))
				restoredDigest, err := BatchDigest(restored)
				require.NoError(t, err)
				require.Equal(t, digest, restoredDigest)
				require.NoError(t, verifier.Verify(receipt, message.Identity, restored))

				// Also retain the extensions as unknown bytes in a concrete batch,
				// as an older generated reader would before forwarding or recovery.
				unknown := proto.Clone(message.Batch).(*data.PacketBatch)
				unknown.Stats.QueueGaugesAvailable = nil
				unknown.Stats.BufferUsageAvailable = nil
				unknown.Stats.ProtoReflect().SetUnknown(append([]byte(nil), stats.GetUnknown()...))
				unknownWire, err := proto.MarshalOptions{Deterministic: true}.Marshal(unknown)
				require.NoError(t, err)
				require.Equal(t, wire, unknownWire)
				require.NoError(t, validateBatchWire(unknownWire, len(unknownWire)))
				require.NoError(t, verifier.Verify(receipt, message.Identity, unknown))
			})
		}
	}
}
