package management

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestDuplicateStatusLegacyWireCompatibility(t *testing.T) {
	// Freeze the previous peer's numeric wire contract independently of the
	// current descriptor. Added diagnostics must not reinterpret fields 1..13.
	names := []string{"attempts", "committed", "duplicates", "in_flight", "repeats_retained", "unsupported_retained", "ambiguous_retained", "capacity_retained", "outside_window_retained", "aborted", "entries", "contributors", "bytes"}
	message := &descriptorpb.DescriptorProto{Name: proto.String("LegacyPacketDuplicateStatus")}
	for i, name := range names {
		message.Field = append(message.Field, &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(int32(i + 1)), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), Type: descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum()})
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{Name: proto.String("legacy_duplicate_status_test.proto"), Syntax: proto.String("proto3"), MessageType: []*descriptorpb.DescriptorProto{message}}, nil)
	require.NoError(t, err)
	legacy := dynamicpb.NewMessage(file.Messages().Get(0))
	current := &PacketDuplicateStatus{Attempts: 1, Committed: 2, Duplicates: 3, InFlight: 4, RepeatsRetained: 5, UnsupportedRetained: 6, AmbiguousRetained: 7, CapacityRetained: 8, OutsideWindowRetained: 9, Aborted: 10, Entries: 11, Contributors: 12, Bytes: 13, Claims: 14, Expired: 15, ExpiredPending: 16, CounterEpoch: 17, CountersSaturated: proto.Bool(false)}
	wire, err := proto.Marshal(current)
	require.NoError(t, err)
	require.NoError(t, proto.Unmarshal(wire, legacy))
	for i := range names {
		require.EqualValues(t, i+1, legacy.Get(legacy.Descriptor().Fields().ByNumber(protoreflect.FieldNumber(i+1))).Uint())
	}
	forwarded, err := proto.Marshal(legacy)
	require.NoError(t, err)
	var restored PacketDuplicateStatus
	require.NoError(t, proto.Unmarshal(forwarded, &restored))
	require.True(t, proto.Equal(current, &restored), "legacy relays preserve additive metadata as unknown fields")
	legacy.ProtoReflect().SetUnknown(nil)
	oldWire, err := proto.Marshal(legacy)
	require.NoError(t, err)
	var oldPeer PacketDuplicateStatus
	require.NoError(t, proto.Unmarshal(oldWire, &oldPeer))
	require.Nil(t, oldPeer.CountersSaturated, "an old report must not claim known-false overflow")
	require.Zero(t, oldPeer.CounterEpoch)
	require.Zero(t, oldPeer.Claims)
	require.EqualValues(t, 13, oldPeer.Bytes)
}
