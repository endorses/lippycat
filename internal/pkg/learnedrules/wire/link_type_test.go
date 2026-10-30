package wire

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketStreamRefusesWideLinkTypeBeforeSending(t *testing.T) {
	for _, linkType := range []uint32{0, 1, 255, 256, 276, 65535, 65536, math.MaxUint32} {
		t.Run(fmt.Sprint(linkType), func(t *testing.T) {
			sink := &packetSink{}
			stream := NewPacketStream(sink, []uint32{EvidenceVersion})
			batch := &data.PacketBatch{Sequence: 7, Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: linkType}}}
			before := proto.Clone(batch)
			err := stream.Send(batch)
			if linkType > 255 {
				require.ErrorIs(t, err, packetwire.ErrWideLinkTypeUnsupported)
				require.Empty(t, sink.sent)
			} else {
				require.NoError(t, err)
				require.Len(t, sink.sent, 1)
				require.Same(t, batch, sink.sent[0])
			}
			require.True(t, proto.Equal(before, batch), "the peer guard must not rewrite provenance")
		})
	}
	// Ordinary registration/readiness still uses a packet-free batch.
	sink := &packetSink{}
	require.NoError(t, NewPacketStream(sink, nil).Send(&data.PacketBatch{HunterId: "hunter"}))
	require.Len(t, sink.sent, 1)
}
