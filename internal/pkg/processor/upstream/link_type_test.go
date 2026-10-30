package upstream

import (
	"context"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTryForwardRejectsWideLinkTypeBeforeQueueOwnership(t *testing.T) {
	manager := NewManager(Config{OutboundQueueSize: 1}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	generation := &connection{ctx: ctx, cancel: cancel, queue: make(chan *data.PacketBatch, 1)}
	generation.accepting.Store(true)
	manager.generation = generation
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: 1}, {Data: []byte{2}, LinkType: 276}}}
	before := proto.Clone(batch)
	require.False(t, manager.TryForward(batch))
	require.Empty(t, generation.queue)
	require.EqualValues(t, 2, manager.DroppedPackets())
	require.True(t, proto.Equal(before, batch))
	batch.Packets[1].LinkType = 255
	require.True(t, manager.TryForward(batch))
	require.Same(t, batch, <-generation.queue)
	require.EqualValues(t, 2, manager.DroppedPackets())
}

type linkTypeRelaySink struct {
	data.RelayDataService_StreamRelayPacketsClient
	sent []*data.RelayPacketMessage
}

func (s *linkTypeRelaySink) Send(message *data.RelayPacketMessage) error {
	s.sent = append(s.sent, message)
	return nil
}

type linkTypeReliableSink struct {
	data.ReliablePacketService_StreamReliablePacketsClient
	sent []*data.ReliablePacketMessage
}

func (s *linkTypeReliableSink) Send(message *data.ReliablePacketMessage) error {
	s.sent = append(s.sent, message)
	return nil
}

func TestRawRelayWrappersRejectWideLinkTypeBeforeUnderlyingSend(t *testing.T) {
	relaySink := &linkTypeRelaySink{}
	relay := &relayStream{RelayDataService_StreamRelayPacketsClient: relaySink, relayID: "relay"}
	reliableSink := &linkTypeReliableSink{}
	reliable := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: reliableSink}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: math.MaxUint32}}}
	before := proto.Clone(batch)
	require.ErrorIs(t, relay.Send(batch), packetwire.ErrWideLinkTypeUnsupported)
	require.ErrorIs(t, reliable.Send(&data.ReliablePacketMessage{Batch: batch}), packetwire.ErrWideLinkTypeUnsupported)
	require.Empty(t, relaySink.sent)
	require.Empty(t, reliableSink.sent)
	require.True(t, proto.Equal(before, batch))

	// Reliable stream opens/loss reports have no packet batch; ordinary relay
	// batches with legacy link types keep their identity and data unchanged.
	open := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: &data.RawPacketIdentity{SourceId: "hunter"}}
	require.NoError(t, reliable.Send(open))
	require.Same(t, open, reliableSink.sent[0])
	batch.Packets[0].LinkType = 255
	require.NoError(t, relay.Send(batch))
	require.NoError(t, reliable.Send(&data.ReliablePacketMessage{Batch: batch}))
	require.Len(t, relaySink.sent, 1)
	require.Same(t, batch, relaySink.sent[0].Batch)
	require.Equal(t, "relay", relaySink.sent[0].RelayId)
	require.Len(t, reliableSink.sent, 2)
	require.Same(t, batch, reliableSink.sent[1].Batch)
}
