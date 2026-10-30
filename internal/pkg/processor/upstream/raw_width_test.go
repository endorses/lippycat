package upstream

import (
	"context"
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

type widthReliableSink struct {
	linkTypeReliableSink
	control *data.ReliablePacketControl
}

func (s *widthReliableSink) Recv() (*data.ReliablePacketControl, error) { return s.control, nil }

type widthRelaySink struct {
	linkTypeRelaySink
	control *data.StreamControl
}

func (s *widthRelaySink) Recv() (*data.StreamControl, error) { return s.control, nil }
func TestReliableRelayWidthUsesActualReadiness(t *testing.T) {
	for _, offer := range []uint32{0, 8, 32} {
		for _, selected := range []uint32{0, 8, 32, 1, 16, 64, math.MaxUint32} {
			t.Run(fmt.Sprintf("%d/%d", offer, selected), func(t *testing.T) {
				sink := &widthReliableSink{control: &data.ReliablePacketControl{RawLinkTypeBits: selected}}
				stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationBits: 32}
				require.NoError(t, stream.Send(&data.ReliablePacketMessage{RawLinkTypeBits: offer}))
				_, err := stream.Recv()
				bits, wantErr := packetwire.ValidateLinkTypeSelection(offer, selected)
				if wantErr != nil {
					require.Error(t, err)
					require.False(t, stream.ready)
					return
				}
				require.NoError(t, err)
				require.Equal(t, bits, stream.RawLinkTypeBits())
				batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: 276, Data: []byte{1}}}}
				err = stream.Send(&data.ReliablePacketMessage{Batch: batch})
				if bits == 32 {
					require.NoError(t, err)
					require.Same(t, batch, sink.sent[1].Batch)
				} else {
					require.ErrorIs(t, err, packetwire.ErrWideLinkTypeUnsupported)
					require.Len(t, sink.sent, 1)
				}
				sink.control.RawLinkTypeBits = 32
				_, err = stream.Recv()
				require.Error(t, err)
			})
		}
	}
	t.Run("registration limits actual readiness", func(t *testing.T) {
		sink := &widthReliableSink{control: &data.ReliablePacketControl{RawLinkTypeBits: 32}}
		stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, registrationBits: 8}
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{RawLinkTypeBits: 32}))
		_, err := stream.Recv()
		require.Error(t, err)
		require.False(t, stream.ready)
	})
}
func TestModernUpstreamGenerationAcceptsWideBeforeQueueOwnership(t *testing.T) {
	manager := NewManager(Config{OutboundQueueSize: 1}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	generation := &connection{ctx: ctx, cancel: cancel, queue: make(chan *data.PacketBatch, 1), rawLinkTypeBits: 32}
	generation.accepting.Store(true)
	manager.generation = generation
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: math.MaxUint32, Data: []byte{1}}}}
	require.True(t, manager.TryForward(batch))
	require.Same(t, batch, <-generation.queue)
	require.Zero(t, manager.DroppedPackets())
	sink := &widthRelaySink{control: &data.StreamControl{RawLinkTypeBits: 32}}
	stream := &relayStream{RelayDataService_StreamRelayPacketsClient: sink, bits: 32}
	require.NoError(t, stream.Send(batch))
	require.Same(t, batch, sink.sent[0].Batch)
	_, err := stream.Recv()
	require.Error(t, err)
}
