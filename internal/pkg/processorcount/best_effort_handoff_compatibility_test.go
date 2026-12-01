package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestBestEffortHandoffLegacyReadersRetainHeartbeatAndReceivedBatchIndependently(t *testing.T) {
	testStageCountersLegacyReaders(t, "best_effort_handed_off_packet_products", 27, 59)
}

func TestRawDestinationRefusalLegacyReadersRetainHeartbeatAndReceivedBatchIndependently(t *testing.T) {
	testStageCountersLegacyReaders(t, "raw_destination_refused_packet_products", 28, 60)
}

func testStageCountersLegacyReaders(t *testing.T, fieldName string, batchNumber, hunterNumber int32) {
	t.Helper()
	dataDescription := protodesc.ToFileDescriptorProto(data.File_data_proto)
	removeOptional := func(file *descriptorpb.FileDescriptorProto, messageName string, number int32) {
		for _, message := range file.MessageType {
			if message.GetName() != messageName {
				continue
			}
			for i, field := range message.Field {
				if field.GetNumber() != number {
					continue
				}
				require.Equal(t, fieldName, field.GetName())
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
	removeOptional(dataDescription, "BatchStats", batchNumber)
	legacyData, err := protodesc.NewFile(dataDescription, protoregistry.GlobalFiles)
	require.NoError(t, err)
	registry := &protoregistry.Files{}
	require.NoError(t, registry.RegisterFile(legacyData))
	managementDescription := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removeOptional(managementDescription, "HunterStats", hunterNumber)
	legacy, err := protodesc.NewFile(managementDescription, registry)
	require.NoError(t, err)
	require.Nil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(protoreflect.FieldNumber(hunterNumber)))
	require.Nil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(protoreflect.FieldNumber(batchNumber)))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(53))
	require.NotNil(t, legacy.Messages().ByName("HunterStats").Fields().ByNumber(54))
	require.NotNil(t, legacyData.Messages().ByName("BatchStats").Fields().ByNumber(22))
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		for _, saturated := range []*bool{nil, proto.Bool(false), proto.Bool(true)} {
			stats := &management.HunterStats{CounterEpoch: "heartbeat-source", CountersSaturated: saturated,
				SelectionRevalidationRejectedPacketProducts: proto.Uint64(3), PacketsDropped: 13, BatchChannelDrops: 11,
				RetirementDiscards: proto.Uint64(2), BatchQueueRefusedPacketProducts: proto.Uint64(5),
				TcpCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "tcp", CountersSaturated: true}}
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: stats}
			batchStats := &data.BatchStats{CounterEpoch: "batch-source", CountersSaturated: proto.Bool(false), Dropped: 19,
				SelectionRevalidationRejectedPacketProducts: proto.Uint64(2), QueueGaugesAvailable: proto.Bool(false)}
			hunterFields := stats.ProtoReflect().Descriptor().Fields()
			batchFields := batchStats.ProtoReflect().Descriptor().Fields()
			if count != nil {
				stats.ProtoReflect().Set(hunterFields.ByNumber(protoreflect.FieldNumber(hunterNumber)), protoreflect.ValueOfUint64(*count))
			}
			batchStats.ProtoReflect().Set(batchFields.ByNumber(protoreflect.FieldNumber(batchNumber)), protoreflect.ValueOfUint64(17))
			reports := &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{OwnerEpoch: "registration", PeerId: "edge", SourceId: "origin", BatchSequence: 7, Stats: batchStats}}}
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

func TestCaptureQueueGateLegacyHeartbeatAndBatchReports(t *testing.T) {
	testStageCountersLegacyReaders(t, "capture_queue_destination_refused_packet_products", 45, 77)
	testStageCountersLegacyReaders(t, "capture_queue_shutdown_refused_packet_products", 46, 78)
}
