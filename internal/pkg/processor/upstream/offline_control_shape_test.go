package upstream

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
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

func TestReliableRelayRefusesLiveFragmentControl(t *testing.T) {
	for _, ready := range []bool{false, true} {
		for _, control := range []*data.ReliablePacketControl{
			{Control: &data.StreamControl{LiveFragmentOriginalsVersion: 1}},
			{LiveFragmentOriginalsVersion: 1},
		} {
			sink := &widthReliableSink{control: control}
			stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink, ready: ready, selected: 8}
			require.ErrorIs(t, stream.Send(&data.ReliablePacketMessage{LiveFragmentOriginalsVersion: 1}), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.Empty(t, sink.sent)
			_, err := stream.Recv()
			require.Error(t, err)
			require.Equal(t, ready, stream.ready)
			require.EqualValues(t, 8, stream.selected)
		}
	}
}

func TestReliableRelayRefusesPhysicalFragmentNegotiation(t *testing.T) {
	for _, versions := range [][2]uint32{{1, 0}, {0, 1}, {1, 1}} {
		sink := &widthReliableSink{control: &data.ReliablePacketControl{FragmentOriginalsVersion: versions[0], FragmentViewRecipeVersion: versions[1]}}
		stream := &reliableGenerationStream{ReliablePacketService_StreamReliablePacketsClient: sink}
		message := &data.ReliablePacketMessage{FragmentOriginalsVersion: versions[0], FragmentViewRecipeVersion: versions[1]}
		require.ErrorIs(t, stream.Send(message), packetwire.ErrFragmentOriginalsUnsupported)
		require.Empty(t, sink.sent)
		require.False(t, stream.opened)
		_, err := stream.Recv()
		require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
		require.False(t, stream.ready)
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
