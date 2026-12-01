package upstream

import (
	"context"
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestReliableRelayPacketViewUsesActualReadiness(t *testing.T) {
	for _, registered := range []uint32{0, 1} {
		for _, offer := range []uint32{0, 1} {
			for _, selected := range []uint32{0, 1, 2} {
				t.Run(fmt.Sprintf("%d/%d/%d", registered, offer, selected), func(t *testing.T) {
					sink := &widthReliableSink{control: &data.ReliablePacketControl{PacketViewProfile: selected}}
					stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationBits: 32, registrationProfile: registered}
					require.NoError(t, stream.Send(&data.ReliablePacketMessage{PacketViewProfile: offer}))
					_, err := stream.Recv()
					if selected > offer || selected > registered {
						require.Error(t, err)
						require.False(t, stream.ready)
						return
					}
					require.NoError(t, err)
					require.Equal(t, selected, stream.PacketViewProfile())
					batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1, PacketViewRecipe: &data.PacketViewRecipe{Version: 1}}}}
					err = stream.Send(&data.ReliablePacketMessage{Batch: batch})
					if selected == 0 {
						require.ErrorIs(t, err, packetwire.ErrPacketViewUnsupported)
						require.Len(t, sink.sent, 1)
					} else {
						require.NoError(t, err)
						require.Same(t, batch, sink.sent[1].Batch)
					}
					sink.control.PacketViewProfile = 1
					_, err = stream.Recv()
					require.Error(t, err)
					require.Error(t, stream.Send(&data.ReliablePacketMessage{PacketViewProfile: 1}))
				})
			}
		}
	}
}

func TestReliableRelayRefusesOfflineTCPOriginals(t *testing.T) {
	const version = packetwire.OfflineTCPOriginalsVersion
	sink := &widthReliableSink{control: &data.ReliablePacketControl{OfflineTcpOriginalsVersion: version}}
	stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationBits: 32}
	err := stream.Send(&data.ReliablePacketMessage{OfflineTcpOriginalsVersion: version})
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Empty(t, sink.sent)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{}))
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.False(t, stream.ready)
	sink.control.OfflineTcpOriginalsVersion = 0
	_, err = stream.Recv()
	require.NoError(t, err)
	err = stream.Send(&data.ReliablePacketMessage{Batch: &data.PacketBatch{Packets: []*data.CapturedPacket{{
		OfflineTcpOriginals: &data.OfflineTCPOriginals{Version: version},
	}}}})
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Len(t, sink.sent, 1)
	sink.control.OfflineTcpOriginalsVersion = version
	_, err = stream.Recv()
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
}
func TestUpstreamPacketViewRefusalBeforeQueueOwnership(t *testing.T) {
	manager := NewManager(Config{OutboundQueueSize: 1}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	generation := &connection{ctx: ctx, cancel: cancel, queue: make(chan *data.PacketBatch, 1)}
	generation.accepting.Store(true)
	manager.generation = generation
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1, PacketViewRecipe: &data.PacketViewRecipe{Version: 1}}}}
	before := proto.Clone(batch)
	require.False(t, manager.TryForward(batch))
	require.Empty(t, generation.queue)
	require.EqualValues(t, 1, manager.DroppedPackets())
	require.True(t, proto.Equal(before, batch))
	batch.Packets[0].PacketViewRecipe = nil
	require.True(t, manager.TryForward(batch))
	require.Same(t, batch, <-generation.queue)
	sink := &widthRelaySink{control: &data.StreamControl{PacketViewProfile: 1}}
	relay := &relayStream{RelayDataService_StreamRelayPacketsClient: sink, profile: 1}
	require.NoError(t, relay.Send(before.(*data.PacketBatch)))
	require.True(t, proto.Equal(before, sink.sent[0].Batch))
	_, err := relay.Recv()
	require.Error(t, err)
}
