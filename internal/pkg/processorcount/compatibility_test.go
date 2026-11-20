package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestLegacyManagementReaderKeepsCounterExtensionsAndSourceScopes(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]int32{"ConnectedHunter": 12, "ProcessorStats": 29, "ProcessorNode": 13}
	for _, message := range description.MessageType {
		if number, ok := removed[message.GetName()]; ok {
			var fields []*descriptorpb.FieldDescriptorProto
			for _, field := range message.Field {
				if field.GetNumber() != number {
					fields = append(fields, field)
				}
			}
			message.Field = fields
		}
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for message, number := range removed {
		require.Nil(t, legacy.Messages().ByName(protoreflect.Name(message)).Fields().ByNumber(protoreflect.FieldNumber(number)))
	}
	for _, state := range []string{"unavailable", "zero", "exact max", "saturated", "future", "empty epoch"} {
		t.Run(state, func(t *testing.T) {
			var work *management.PacketWorkCounters
			var receipt *management.PacketReceiptCounters
			if state != "unavailable" {
				work = &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor-work"}
				receipt = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
			}
			switch state {
			case "exact max", "saturated":
				work.ProcessedPacketProducts = math.MaxUint64
				work.UpstreamHandedOffPacketProducts = 5
				work.ProcessedSaturated = state == "saturated"
				receipt.AcceptedPacketProducts = math.MaxUint64
				receipt.CountersSaturated = state == "saturated"
			case "future":
				work.Version, receipt.Version = 2, 2
			case "empty epoch":
				work.CounterEpoch, receipt.CounterEpoch = "", ""
			}
			source := &management.ConnectedHunter{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{PacketsCaptured: 7, CounterEpoch: "source", CountersSaturated: proto.Bool(true)}, PacketReceiptCounters: receipt}
			stats := &management.ProcessorStats{ProcessorId: "receiver", PacketWorkCounters: work}
			if work != nil {
				stats.TotalPacketsReceived = work.ProcessedPacketProducts
				stats.TotalPacketsForwarded = work.UpstreamHandedOffPacketProducts
			}
			status := &management.StatusResponse{Hunters: []*management.ConnectedHunter{source}, ProcessorStats: stats}
			topology := &management.TopologyResponse{Processor: &management.ProcessorNode{ProcessorId: "receiver", Hunters: []*management.ConnectedHunter{source}, PacketWorkCounters: work, DownstreamProcessors: []*management.ProcessorNode{{ProcessorId: "child", PacketWorkCounters: work, Hunters: []*management.ConnectedHunter{source}}}}}
			for _, message := range []proto.Message{status, topology} {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained, "old status/topology readers retain additive metadata without changing legacy/source scopes")
				restored := message.ProtoReflect().New().Interface()
				require.NoError(t, proto.Unmarshal(retained, restored))
				require.True(t, proto.Equal(message, restored))
			}
			require.Equal(t, state == "zero" || state == "exact max" || state == "saturated", ValidWork(work))
			require.Equal(t, state == "zero" || state == "exact max" || state == "saturated", ValidReceipt(receipt))
			require.Equal(t, "source", source.Stats.CounterEpoch)
			require.True(t, source.Stats.GetCountersSaturated())
			require.False(t, source.GetSourceStatsReported(), "receipt availability does not claim a source report")
		})
	}
}
