package management

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestPacketQueueHeartbeatLegacyCompatibility(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(File_management_proto)
	for _, message := range file.MessageType {
		if message.GetName() != "HunterStats" {
			continue
		}
		fields := message.Field[:0]
		for _, field := range message.Field {
			if field.GetNumber() != 57 {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	olderFile, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	require.NoError(t, err)
	olderDescriptor := olderFile.Messages().ByName("HunterHeartbeat")
	for _, queues := range []*data.PacketQueueTelemetry{nil, {Version: 1}, {Version: 1, Capture: &data.CapturePacketQueues{OwnerEpoch: "measured-unbuffered"}}, {Version: 2, BatchQueue: &data.PacketBatchQueue{OwnerEpoch: "future", Capacity: 7}}} {
		current := &HunterHeartbeat{HunterId: "edge", Stats: &HunterStats{CounterEpoch: "source", ObservedCaptureBoundaryRefusedAttempts: proto.Uint64(0), PacketQueues: queues}}
		wire, err := proto.Marshal(current)
		require.NoError(t, err)
		older := dynamicpb.NewMessage(olderDescriptor)
		require.NoError(t, proto.Unmarshal(wire, older))
		stats := older.Get(olderDescriptor.Fields().ByName("stats")).Message()
		require.Nil(t, stats.Descriptor().Fields().ByNumber(57))
		require.NotNil(t, stats.Descriptor().Fields().ByNumber(56))
		require.Equal(t, queues != nil, len(stats.GetUnknown()) > 0)
		forwarded, err := proto.Marshal(older)
		require.NoError(t, err)
		restored := &HunterHeartbeat{}
		require.NoError(t, proto.Unmarshal(forwarded, restored))
		require.True(t, proto.Equal(current, restored))
	}
}
