package packetspool

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestPacketQueueTelemetryRecoveryPreservesOriginalObservation(t *testing.T) {
	for _, version := range []uint32{0, 1, 2} {
		t.Run(map[uint32]string{0: "legacy absent", 1: "measured zero", 2: "future opaque extension"}[version], func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			input := packet("original")
			input.Stats = &data.BatchStats{CounterEpoch: "source"}
			if version != 0 {
				queues := &data.PacketQueueTelemetry{Version: version, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "original-pool", ByteLimit: 1024}}
				if version == 2 {
					unknown := protowire.AppendTag(nil, 100, protowire.BytesType)
					queues.ProtoReflect().SetUnknown(protowire.AppendString(unknown, "future diagnostic"))
				}
				payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(queues)
				require.NoError(t, err)
				// This is how an earlier retained reader represents field 25:
				// opaque outer statistics bytes, without the new generated type.
				unknown := protowire.AppendTag(nil, 25, protowire.BytesType)
				input.Stats.ProtoReflect().SetUnknown(protowire.AppendBytes(unknown, payload))
			}
			stored, err := s.Enqueue(input)
			require.NoError(t, err)
			require.True(t, stored.Committed)
			before, err := proto.MarshalOptions{Deterministic: true}.Marshal(stored.Batch)
			require.NoError(t, err)
			digest, err := packetreceipt.BatchDigest(stored.Batch)
			require.NoError(t, err)
			identity := s.Identity()
			require.NoError(t, s.Close())
			reopened, err := Open(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			require.Equal(t, identity, reopened.Identity())
			read := func() *data.PacketBatch {
				t.Helper()
				batches, err := reopened.BatchesAfter(0, 1)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(batches[0])
				require.NoError(t, err)
				require.Equal(t, before, wire)
				after, err := packetreceipt.BatchDigest(batches[0])
				require.NoError(t, err)
				require.Equal(t, digest, after)
				return batches[0]
			}
			replayed := read()
			if version == 0 {
				require.Nil(t, replayed.Stats.PacketQueues)
			} else {
				require.Equal(t, version, replayed.Stats.PacketQueues.Version)
				require.Equal(t, "original-pool", replayed.Stats.PacketQueues.ForwardingPayload.OwnerEpoch)
				require.Equal(t, version == 2, len(replayed.Stats.PacketQueues.ProtoReflect().GetUnknown()) > 0)
				replayed.Stats.PacketQueues.ForwardingPayload.OwnerEpoch = "later-pool"
				replayed.Stats.PacketQueues.ForwardingPayload.ReservedBytes = 99
			}
			input.Stats.PacketQueues = &data.PacketQueueTelemetry{Version: 1}
			stored.Batch.Stats.PacketQueues = &data.PacketQueueTelemetry{Version: 1}
			read()
			require.True(t, reopened.Contains(stored.Sequence), "sampling and recovery cannot retire custody")
		})
	}
}
