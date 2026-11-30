package management

import (
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestRawPacketCountersCrossLegacyManagementPeer(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(File_management_proto)
	for _, message := range file.MessageType {
		if message.GetName() == "RawPacketStatus" {
			message.Field = slices.DeleteFunc(message.Field, func(f *descriptorpb.FieldDescriptorProto) bool {
				return f.GetNumber() == 22 || f.GetNumber() == 23
			})
		}
	}
	oldFile, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	require.NoError(t, err)
	oldType := oldFile.Messages().ByName("RawPacketStatus")
	current := &RawPacketStatus{
		Profile: "reliable", Replayed: math.MaxUint64, Duplicates: 4, Late: 3, Dropped: 11,
		SpoolLosses: &RawPacketSpoolLossCounters{
			Version: 1, CounterEpoch: "sender", UnmeasuredRecords: 7, ExhaustedPacketProducts: 19,
		},
		Receiver: &RawPacketReceiverCounters{
			Version: 1, CounterEpoch: "receiver",
			CheckpointedPacketProducts: math.MaxUint64, CheckpointedSaturated: true,
			DuplicatePacketProducts: 4, LatePacketObservations: 3,
		},
	}
	wire, err := proto.Marshal(current)
	require.NoError(t, err)
	old := dynamicpb.NewMessage(oldType)
	require.NoError(t, proto.Unmarshal(wire, old))
	require.Equal(t, uint64(math.MaxUint64), old.Get(oldType.Fields().ByNumber(9)).Uint())
	require.Equal(t, uint64(4), old.Get(oldType.Fields().ByNumber(10)).Uint())
	require.Equal(t, uint64(11), old.Get(oldType.Fields().ByNumber(11)).Uint())
	require.Equal(t, uint64(3), old.Get(oldType.Fields().ByNumber(12)).Uint())
	require.NotEmpty(t, old.GetUnknown())

	forwarded, err := proto.Marshal(old)
	require.NoError(t, err)
	var restored RawPacketStatus
	require.NoError(t, proto.Unmarshal(forwarded, &restored))
	require.True(t, proto.Equal(current, &restored))

	// A legacy producer can report nonzero counters without an epoch. Its
	// values cannot establish a measured lifetime or a known overflow state.
	old.SetUnknown(nil)
	legacy, err := proto.Marshal(old)
	require.NoError(t, err)
	require.NoError(t, proto.Unmarshal(legacy, &restored))
	require.Nil(t, restored.Receiver)
	require.Nil(t, restored.SpoolLosses)
	require.Equal(t, current.Dropped, restored.Dropped)
	require.Equal(t, current.Replayed, restored.Replayed)
}
