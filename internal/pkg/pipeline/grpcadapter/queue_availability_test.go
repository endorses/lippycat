package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchQueueAvailabilityRoundTrip(t *testing.T) {
	for _, queues := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
		for _, usage := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			original := &data.PacketBatch{Stats: &data.BatchStats{
				QueueGaugesAvailable: queues, BufferUsageAvailable: usage,
				BufferUsage: 17, CaptureBufferRegularLen: 1, CaptureBufferRegularCapacity: 6,
			}}
			encoded, err := proto.Marshal(original)
			require.NoError(t, err)
			decoded := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(encoded, decoded))
			domain, err := FromPacketBatch(decoded)
			require.NoError(t, err)
			require.Equal(t, queues != nil, domain.Stats.QueueGaugesAvailableKnown)
			require.Equal(t, usage != nil, domain.Stats.BufferUsageAvailableKnown)
			wire, err := ToPacketBatch(domain)
			require.NoError(t, err)
			require.True(t, proto.Equal(original.Stats, wire.Stats))
			if decoded.Stats.QueueGaugesAvailable != nil {
				*decoded.Stats.QueueGaugesAvailable = !*decoded.Stats.QueueGaugesAvailable
				require.Equal(t, queues, wire.Stats.QueueGaugesAvailable)
			}
			if decoded.Stats.BufferUsageAvailable != nil {
				*decoded.Stats.BufferUsageAvailable = !*decoded.Stats.BufferUsageAvailable
				require.Equal(t, usage, wire.Stats.BufferUsageAvailable)
			}
		}
	}
	absent, err := FromPacketBatch(&data.PacketBatch{})
	require.NoError(t, err)
	wire, err := ToPacketBatch(absent)
	require.NoError(t, err)
	require.Nil(t, wire.Stats)
}
