package wire

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketViewStreamContractIsFrozenAndAtomic(t *testing.T) {
	for _, profile := range []uint32{0, 1, 2} {
		sink := &widthPacketSink{control: &data.StreamControl{}}
		stream := NewPacketStream(sink, nil, 32, profile)
		batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: 1, Data: []byte{2}, CaptureLength: 1, OriginalLength: 1, PacketViewRecipe: &data.PacketViewRecipe{Version: 1}}}}
		before := proto.Clone(batch)
		err := stream.Send(batch)
		switch profile {
		case 0:
			require.ErrorIs(t, err, packetwire.ErrPacketViewUnsupported)
		case 1:
			require.NoError(t, err)
			require.Same(t, batch, sink.sent[0])
		case 2:
			require.ErrorIs(t, err, packetwire.ErrInvalidPacketViewProfile)
		}
		require.True(t, proto.Equal(before, batch))
		sink.control.PacketViewProfile = 1
		_, err = stream.Recv()
		require.Error(t, err)
	}
}
