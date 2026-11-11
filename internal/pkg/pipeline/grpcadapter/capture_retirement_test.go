package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCaptureQueueRetirementPresenceAndCompatibilityRoundTrip(t *testing.T) {
	for _, refused := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		original := &data.PacketBatch{Stats: &data.BatchStats{Dropped: 20, BatchChannelDrops: 10, CaptureQueueRetiredPacketProducts: refused}}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		decoded := &data.PacketBatch{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		domain, err := FromPacketBatch(decoded)
		require.NoError(t, err)
		require.Equal(t, refused != nil, domain.Stats.CaptureQueueRetiredPacketProductsKnown)
		require.Equal(t, original.Stats.GetCaptureQueueRetiredPacketProducts(), domain.Stats.CaptureQueueRetiredPacketProducts)
		wire, err := ToPacketBatch(domain)
		require.NoError(t, err)
		require.Equal(t, refused != nil, wire.Stats.CaptureQueueRetiredPacketProducts != nil)
		require.Equal(t, original.Stats.GetCaptureQueueRetiredPacketProducts(), wire.Stats.GetCaptureQueueRetiredPacketProducts())
		require.EqualValues(t, 20, wire.Stats.Dropped, "independent retirement units must not alter legacy drop totals")
		require.EqualValues(t, 10, wire.Stats.BatchChannelDrops)
		if decoded.Stats.CaptureQueueRetiredPacketProducts != nil {
			*decoded.Stats.CaptureQueueRetiredPacketProducts = 99
			require.Equal(t, original.Stats.GetCaptureQueueRetiredPacketProducts(), wire.Stats.GetCaptureQueueRetiredPacketProducts(), "snapshots do not borrow optional scalar storage")
		}
	}
}

func TestHunterCaptureQueueRetirementPresenceSurvivesWireRoundTrip(t *testing.T) {
	for _, refused := range []*uint64{nil, proto.Uint64(0), proto.Uint64(7)} {
		original := &management.HunterStats{PacketsDropped: 20, BatchChannelDrops: 10, CaptureQueueRetiredPacketProducts: refused}
		encoded, err := proto.Marshal(original)
		require.NoError(t, err)
		decoded := &management.HunterStats{}
		require.NoError(t, proto.Unmarshal(encoded, decoded))
		require.Equal(t, refused != nil, decoded.CaptureQueueRetiredPacketProducts != nil)
		require.Equal(t, original.GetCaptureQueueRetiredPacketProducts(), decoded.GetCaptureQueueRetiredPacketProducts())
		require.EqualValues(t, 20, decoded.PacketsDropped)
		require.EqualValues(t, 10, decoded.BatchChannelDrops)
	}
}
