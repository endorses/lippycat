package management

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestPacketDiscardCausesAcrossLegacyReaders(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		message                  proto.Message
		firstNew, mixed, retired protoreflect.FieldNumber
	}{
		{"heartbeat", &HunterStats{
			BatchChannelDrops: 7, RetirementDiscards: proto.Uint64(4),
			ShutdownDiscardedPacketProducts: proto.Uint64(0), ManagerRetirementDiscardedPacketProducts: proto.Uint64(3),
			ForwardingRepresentationRefusedPacketProducts: proto.Uint64(6),
			BestEffortNoStreamPacketProducts:              proto.Uint64(0), BestEffortEncodingErrorPacketProducts: proto.Uint64(1),
			BestEffortDiskWriteFailedPacketProducts: proto.Uint64(0), BestEffortDiskReplayDiscardedPacketProducts: proto.Uint64(2), BestEffortDiskReplayDiscardedUnknownRecords: proto.Uint64(0),
			BestEffortDiskCapacityRefusedPacketProducts: proto.Uint64(0),
			DnsAnalysisLostOriginalRecords:              proto.Uint64(0),
			PacketAnalysisLostOriginalRecords:           proto.Uint64(0),
			ForwardingPayloadRefusedPacketProducts:      proto.Uint64(0), ForwardingMetadataRefusedPacketProducts: proto.Uint64(4),
			NativeAnalysisLostOriginalRecords: proto.Uint64(3), ForwardingMetadataEncodingErrorPacketProducts: proto.Uint64(0),
		}, 62, 12, 46},
		{"batch", &data.BatchStats{
			BatchChannelDrops: 7, RetirementDiscards: proto.Uint64(4),
			ShutdownDiscardedPacketProducts: proto.Uint64(0), ManagerRetirementDiscardedPacketProducts: proto.Uint64(3),
			ForwardingRepresentationRefusedPacketProducts: proto.Uint64(0),
			BestEffortNoStreamPacketProducts:              proto.Uint64(2), BestEffortEncodingErrorPacketProducts: proto.Uint64(0),
			BestEffortDiskWriteFailedPacketProducts: proto.Uint64(3), BestEffortDiskReplayDiscardedPacketProducts: proto.Uint64(0), BestEffortDiskReplayDiscardedUnknownRecords: proto.Uint64(3),
			BestEffortDiskCapacityRefusedPacketProducts: proto.Uint64(3),
			DnsAnalysisLostOriginalRecords:              proto.Uint64(3),
			PacketAnalysisLostOriginalRecords:           proto.Uint64(3),
			ForwardingPayloadRefusedPacketProducts:      proto.Uint64(5), ForwardingMetadataRefusedPacketProducts: proto.Uint64(0),
			NativeAnalysisLostOriginalRecords: proto.Uint64(0), ForwardingMetadataEncodingErrorPacketProducts: proto.Uint64(8),
		}, 30, 7, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := tc.message.ProtoReflect()
			// Model the two established aggregates independently of the new descriptor.
			legacyFile, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
				Name: proto.String("legacy_discard_stats.proto"), Syntax: proto.String("proto3"),
				MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Stats"), Field: []*descriptorpb.FieldDescriptorProto{
					{Name: proto.String("batch_channel_drops"), Number: proto.Int32(int32(tc.mixed)), Type: descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum()},
					{Name: proto.String("retirement_discards"), Number: proto.Int32(int32(tc.retired)), Type: descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum()},
				}}},
			}, nil)
			require.NoError(t, err)
			old := dynamicpb.NewMessage(legacyFile.Messages().Get(0))
			payload, err := proto.Marshal(tc.message)
			require.NoError(t, err)
			require.NoError(t, proto.Unmarshal(payload, old))
			require.EqualValues(t, 7, old.Get(old.Descriptor().Fields().ByNumber(tc.mixed)).Uint())
			require.EqualValues(t, 4, old.Get(old.Descriptor().Fields().ByNumber(tc.retired)).Uint())

			payload, err = proto.Marshal(old)
			require.NoError(t, err)
			roundtrip := message.New()
			require.NoError(t, proto.Unmarshal(payload, roundtrip.Interface()))
			require.True(t, proto.Equal(tc.message, roundtrip.Interface()))

			old.SetUnknown(nil)
			payload, err = proto.Marshal(old)
			require.NoError(t, err)
			require.NoError(t, proto.Unmarshal(payload, roundtrip.Interface()))
			fields := roundtrip.Descriptor().Fields()
			nativeLoss := fields.ByName("native_analysis_lost_original_records")
			require.True(t, nativeLoss.HasPresence())
			require.False(t, roundtrip.Has(nativeLoss))
			encodingErrors := fields.ByName("forwarding_metadata_encoding_error_packet_products")
			require.True(t, encodingErrors.HasPresence())
			require.False(t, roundtrip.Has(encodingErrors))
			for offset := range 9 {
				field := fields.ByNumber(tc.firstNew + protoreflect.FieldNumber(offset))
				require.True(t, field.HasPresence())
				require.False(t, roundtrip.Has(field))
			}
		})
	}
}
