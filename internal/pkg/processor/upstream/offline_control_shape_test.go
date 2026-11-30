package upstream

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestReliableRelayUnknownControlFieldsRefuseBeforeState(t *testing.T) {
	for _, ready := range []bool{false, true} {
		for _, nested := range []bool{false, true} {
			control := &data.ReliablePacketControl{Control: &data.StreamControl{}}
			if nested {
				control.Control.ProtoReflect().SetUnknown([]byte{0x3a, 0})
			} else {
				control.ProtoReflect().SetUnknown([]byte{0x4a, 0})
			}
			before := proto.Clone(control)
			sink := &widthReliableSink{control: control}
			stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, ready: ready, offered: 32, registrationBits: 32, selected: 8}
			_, err := stream.Recv()
			require.Error(t, err)
			require.Equal(t, ready, stream.ready)
			require.EqualValues(t, 8, stream.selected)
			require.Zero(t, stream.selectedOffline)
			require.True(t, proto.Equal(before, control))
		}
	}
}

func TestReliableRelayWrongWireOfferNeverPublishesOrForwards(t *testing.T) {
	for _, opened := range []bool{false, true} {
		sink := &widthReliableSink{}
		stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, opened: opened}
		message := &data.ReliablePacketMessage{PacketViewProfile: 1, OfflineProvenanceVersion: 1}
		message.ProtoReflect().SetUnknown([]byte{0x6a, 0}) // field13 present with bytes rather than varint
		before := proto.Clone(message)
		require.Error(t, stream.Send(message))
		require.Empty(t, sink.sent)
		require.Equal(t, opened, stream.opened)
		require.Zero(t, stream.offeredOffline)
		require.Zero(t, stream.offeredProfile)
		require.True(t, proto.Equal(before, message))
	}
}
