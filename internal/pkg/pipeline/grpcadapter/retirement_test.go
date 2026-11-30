package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBatchRetirementPresenceAndCompatibilityRoundTrip(t *testing.T) {
	for _, retirement := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		original := &data.PacketBatch{Stats: &data.BatchStats{Dropped: 10, BatchChannelDrops: 3, RetirementDiscards: retirement}}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		decoded := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		domain, err := FromPacketBatch(decoded)
		require.NoError(t, err)
		require.Equal(t, retirement != nil, domain.Stats.RetirementDiscardsKnown)
		require.Equal(t, original.Stats.GetRetirementDiscards(), domain.Stats.RetirementDiscards)
		wire, err := ToPacketBatch(domain)
		require.NoError(t, err)
		require.Equal(t, retirement != nil, wire.Stats.RetirementDiscards != nil)
		require.Equal(t, original.Stats.GetRetirementDiscards(), wire.Stats.GetRetirementDiscards())
		require.EqualValues(t, 10, wire.Stats.Dropped, "adapter does not add a stage to an already aggregated total")
		require.EqualValues(t, 3, wire.Stats.BatchChannelDrops)
		if decoded.Stats.RetirementDiscards != nil {
			*decoded.Stats.RetirementDiscards = 99
			require.Equal(t, original.Stats.GetRetirementDiscards(), wire.Stats.GetRetirementDiscards(), "domain/wire snapshots do not borrow optional scalar storage")
		}
	}
}

func TestDiscardStageAvailabilityRoundTrip(t *testing.T) {
	for _, shutdown := range []*uint64{nil, proto.Uint64(0), proto.Uint64(5)} {
		for _, retirement := range []*uint64{nil, proto.Uint64(0), proto.Uint64(2)} {
			original := &data.PacketBatch{Stats: &data.BatchStats{Dropped: 11, ShutdownDiscardedPacketProducts: shutdown, ManagerRetirementDiscardedPacketProducts: retirement}}
			batch, err := FromPacketBatch(original)
			require.NoError(t, err)
			wire, err := ToPacketBatch(batch)
			require.NoError(t, err)
			require.Equal(t, shutdown, wire.Stats.ShutdownDiscardedPacketProducts)
			require.Equal(t, retirement, wire.Stats.ManagerRetirementDiscardedPacketProducts)
			require.Equal(t, original.Stats.Dropped, wire.Stats.Dropped)
		}
	}
}
