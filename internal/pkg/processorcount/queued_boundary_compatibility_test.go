package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestQueuedBoundaryRefusalLegacyReadersRetainHeartbeatAndReceivedBatchIndependently(t *testing.T) {
	dataDescription := protodesc.ToFileDescriptorProto(data.File_data_proto)
	removeOptional := func(file *descriptorpb.FileDescriptorProto, messageName string, number int32, name string) {
		for _, message := range file.MessageType {
			if message.GetName() != messageName {
				continue
			}
			for i, field := range message.Field {
				if field.GetNumber() != number {
					continue
				}
				require.Equal(t, name, field.GetName())
				require.True(t, field.GetProto3Optional())
				require.NotNil(t, field.OneofIndex)
				oneof := field.GetOneofIndex()
				message.Field = append(message.Field[:i], message.Field[i+1:]...)
				message.OneofDecl = append(message.OneofDecl[:oneof], message.OneofDecl[oneof+1:]...)
				for _, retained := range message.Field {
					if retained.OneofIndex != nil && *retained.OneofIndex > oneof {
						*retained.OneofIndex--
					}
				}
				return
			}
		}
		t.Fatalf("missing %s field %d", messageName, number)
	}
	removeOptional(dataDescription, "BatchStats", 26, "queued_boundary_refused_packet_products")
	removeOptional(dataDescription, "BatchStats", 47, "native_sip_metadata_retention_refused_packet_products")
	removeOptional(dataDescription, "BatchStats", 48, "application_filter_rejected_packet_products")
	legacyData, err := protodesc.NewFile(dataDescription, protoregistry.GlobalFiles)
	require.NoError(t, err)
	registry := &protoregistry.Files{}
	require.NoError(t, registry.RegisterFile(legacyData))
	managementDescription := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removeOptional(managementDescription, "HunterStats", 58, "queued_boundary_refused_packet_products")
	removeOptional(managementDescription, "HunterStats", 79, "native_sip_metadata_retention_refused_packet_products")
	removeOptional(managementDescription, "HunterStats", 80, "application_filter_rejected_packet_products")
	legacy, err := protodesc.NewFile(managementDescription, registry)
	require.NoError(t, err)
	require.Nil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(58))
	require.Nil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(26))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(53))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(54))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(55))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(56))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(57))
	require.NotNil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(24))
	require.NotNil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(25))
	require.NotNil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(23))
	require.NotNil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(22))
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			stats := &management.HunterStats{CounterEpoch: "heartbeat-source", CountersSaturated: saturated,
				ApplicationFilterRejectedPacketProducts:         count,
				NativeSipMetadataRetentionRefusedPacketProducts: count,
				QueuedBoundaryRefusedPacketProducts:             count, SendErrorPacketProducts: proto.Uint64(4), SelectionRevalidationRejectedPacketProducts: proto.Uint64(3), PacketsDropped: 13, BatchChannelDrops: 11,
				RetirementDiscards: proto.Uint64(2), BatchQueueRefusedPacketProducts: proto.Uint64(5),
				TcpCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "tcp", CountersSaturated: true}}
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: stats}
			reports := &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{OwnerEpoch: "registration", PeerId: "edge", SourceId: "origin", BatchSequence: 7,
				Stats: &data.BatchStats{CounterEpoch: "batch-source", CountersSaturated: proto.Bool(false), QueuedBoundaryRefusedPacketProducts: proto.Uint64(17), SendErrorPacketProducts: proto.Uint64(7), Dropped: 19,
					ApplicationFilterRejectedPacketProducts:         proto.Uint64(12),
					NativeSipMetadataRetentionRefusedPacketProducts: proto.Uint64(11), SelectionRevalidationRejectedPacketProducts: proto.Uint64(2), QueueGaugesAvailable: proto.Bool(false)}}}}
			processor := &management.ProcessorNode{ProcessorId: "receiver", Hunters: []*management.ConnectedHunter{hunter}, PacketBatchReports: reports,
				DownstreamProcessors: []*management.ProcessorNode{{ProcessorId: "child", Hunters: []*management.ConnectedHunter{hunter}}}}
			for _, message := range []proto.Message{
				&management.HunterHeartbeat{HunterId: "edge", Stats: stats},
				&management.StatusResponse{Hunters: []*management.ConnectedHunter{hunter}, ProcessorStats: &management.ProcessorStats{PacketBatchReports: reports}},
				&management.TopologyResponse{Processor: processor},
			} {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained, "two independently owned snapshots retain their exact unknown scalar bytes")
				restored := message.ProtoReflect().New().Interface()
				require.NoError(t, proto.Unmarshal(retained, restored))
				require.True(t, proto.Equal(message, restored))
			}
		}
	}
}
