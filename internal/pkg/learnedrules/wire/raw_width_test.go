package wire

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type widthPacketSink struct {
	packetSink
	control *data.StreamControl
}

func (s *widthPacketSink) Recv() (*data.StreamControl, error) { return s.control, nil }
func TestPacketStreamFreezesRawWidthAndPreservesOpaqueCodes(t *testing.T) {
	for _, bits := range []uint32{0, 8, 32, 16} {
		sink := &widthPacketSink{}
		stream := NewPacketStream(sink, nil, bits)
		batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: math.MaxUint32, Data: []byte{2}}}}
		before := proto.Clone(batch)
		err := stream.Send(batch)
		switch bits {
		case 32:
			require.NoError(t, err)
			require.Same(t, batch, sink.sent[0])
		case 16:
			require.ErrorIs(t, err, packetwire.ErrInvalidLinkTypeBits)
		default:
			require.ErrorIs(t, err, packetwire.ErrWideLinkTypeUnsupported)
		}
		require.True(t, proto.Equal(before, batch))
		sink.control = &data.StreamControl{}
		if bits != 16 {
			_, err = stream.Recv()
			require.NoError(t, err)
		}
		sink.control.RawLinkTypeBits = 32
		_, err = stream.Recv()
		require.Error(t, err)
	}
}
