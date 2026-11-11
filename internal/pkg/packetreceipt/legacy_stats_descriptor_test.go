package packetreceipt

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// legacyStatsDescriptor constructs an older BatchStats view while preserving
// all retained optional fields and their original oneof memberships. Each
// removed optional field owns one synthetic oneof; its removal shifts indexes
// of retained oneofs, so trimming declarations alone is not sufficient.
func legacyStatsDescriptor(t *testing.T, removedNames ...string) protoreflect.FileDescriptor {
	t.Helper()
	descriptor := protodesc.ToFileDescriptorProto(data.File_data_proto)
	removed := make(map[string]bool, len(removedNames))
	for _, name := range removedNames {
		removed[name] = true
	}
	found := false
	for _, message := range descriptor.MessageType {
		if message.GetName() != "BatchStats" {
			continue
		}
		found = true
		removedOneofs := make(map[int32]bool)
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if !removed[field.GetName()] {
				fields = append(fields, field)
				continue
			}
			delete(removed, field.GetName())
			if field.OneofIndex != nil {
				require.True(t, field.GetProto3Optional(), "legacy fixture only removes synthetic optional oneofs")
				index := field.GetOneofIndex()
				require.GreaterOrEqual(t, index, int32(0))
				require.Less(t, int(index), len(message.OneofDecl))
				require.Equal(t, "_"+field.GetName(), message.OneofDecl[index].GetName())
				removedOneofs[index] = true
			}
		}
		indexes := make(map[int32]int32)
		var oneofs []*descriptorpb.OneofDescriptorProto
		for index, oneof := range message.OneofDecl {
			if removedOneofs[int32(index)] {
				continue
			}
			indexes[int32(index)] = int32(len(oneofs))
			oneofs = append(oneofs, oneof)
		}
		for _, field := range fields {
			if field.OneofIndex == nil {
				continue
			}
			index, ok := indexes[field.GetOneofIndex()]
			require.True(t, ok, "retained field cannot belong to a removed oneof")
			field.OneofIndex = proto.Int32(index)
		}
		message.Field, message.OneofDecl = fields, oneofs
	}
	require.True(t, found)
	require.Empty(t, removed, "every removed field must exist in the current descriptor")
	legacy, err := protodesc.NewFile(descriptor, protoregistry.GlobalFiles)
	require.NoError(t, err)
	stats := legacy.Messages().ByName("BatchStats")
	for _, name := range removedNames {
		require.Nil(t, stats.Fields().ByName(protoreflect.Name(name)))
	}
	return legacy
}
