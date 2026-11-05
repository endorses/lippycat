package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchQueueRefusalPresenceAndCompatibilityRoundTrip(t *testing.T) {
	for _, refused := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		original := &data.PacketBatch{Stats: &data.BatchStats{Dropped: 20, BatchChannelDrops: 10, BatchQueueRefusedPacketProducts: refused}}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		decoded := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		domain, err := FromPacketBatch(decoded)
		require.NoError(t, err)
		require.Equal(t, refused != nil, domain.Stats.BatchQueueRefusedPacketProductsKnown)
		require.Equal(t, original.Stats.GetBatchQueueRefusedPacketProducts(), domain.Stats.BatchQueueRefusedPacketProducts)
		wire, err := ToPacketBatch(domain)
		require.NoError(t, err)
		require.Equal(t, refused != nil, wire.Stats.BatchQueueRefusedPacketProducts != nil)
		require.Equal(t, original.Stats.GetBatchQueueRefusedPacketProducts(), wire.Stats.GetBatchQueueRefusedPacketProducts())
		require.EqualValues(t, 20, wire.Stats.Dropped, "queue subset must not be added to the inclusive total")
		require.EqualValues(t, 10, wire.Stats.BatchChannelDrops)
		if decoded.Stats.BatchQueueRefusedPacketProducts != nil {
			*decoded.Stats.BatchQueueRefusedPacketProducts = 99
			require.Equal(t, original.Stats.GetBatchQueueRefusedPacketProducts(), wire.Stats.GetBatchQueueRefusedPacketProducts(), "snapshots do not borrow optional scalar storage")
		}
	}
}

func TestHunterQueueRefusalPresenceSurvivesWireRoundTrip(t *testing.T) {
	for _, refused := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		original := &management.HunterStats{PacketsDropped: 20, BatchChannelDrops: 10, BatchQueueRefusedPacketProducts: refused}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		decoded := &management.HunterStats{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		require.Equal(t, refused != nil, decoded.BatchQueueRefusedPacketProducts != nil)
		require.Equal(t, original.GetBatchQueueRefusedPacketProducts(), decoded.GetBatchQueueRefusedPacketProducts())
		require.EqualValues(t, 20, decoded.PacketsDropped)
		require.EqualValues(t, 10, decoded.BatchChannelDrops)
	}
}
