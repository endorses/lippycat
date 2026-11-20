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

func TestLegacyManagementReaderRetainsForwardingCountersAcrossNestedTopology(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]int32{"RouteStatus": 9, "ProcessorNode": 14}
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
	for _, state := range []string{"absent", "empty message", "zero", "exact max", "saturated", "future", "empty epoch"} {
		t.Run(state, func(t *testing.T) {
			var counters *management.ForwardingCounters
			if state != "absent" {
				counters = &management.ForwardingCounters{Version: Version, CounterEpoch: "forwarding-owner"}
			}
			switch state {
			case "empty message":
				counters = &management.ForwardingCounters{}
			case "exact max", "saturated":
				counters.DroppedBatchAttempts, counters.DroppedPacketProducts = math.MaxUint64, math.MaxUint64
				counters.CaptureEventLossObservations, counters.AnalysisEventLossObservations, counters.QueueEventLossObservations = math.MaxUint64, math.MaxUint64, math.MaxUint64
				counters.UnsupportedEventLossObservations, counters.TransportEventLossObservations = math.MaxUint64, math.MaxUint64
				// These markers belong to individual counters. Other exact maximum
				// values must not inherit a neighbor's lower-bound qualification.
				counters.DroppedBatchAttemptsSaturated = state == "saturated"
				counters.QueueEventLossSaturated = state == "saturated"
				counters.TransportEventLossSaturated = state == "saturated"
			case "future":
				counters.Version = Version + 1
			case "empty epoch":
				counters.CounterEpoch = ""
			}
			qualified := state == "zero" || state == "exact max" || state == "saturated"
			require.Equal(t, qualified, ValidForwarding(counters))
			var childCounters *management.ForwardingCounters
			if counters != nil {
				childCounters = proto.Clone(counters).(*management.ForwardingCounters)
				if childCounters.CounterEpoch != "" {
					childCounters.CounterEpoch = "child-forwarding-owner"
				}
			}
			work := &management.PacketWorkCounters{Version: Version, CounterEpoch: "work-owner", ProcessedPacketProducts: 3, UpstreamHandedOffPacketProducts: 2}
			receipt := &management.PacketReceiptCounters{Version: Version, CounterEpoch: "receipt-owner", AcceptedPacketProducts: 11}
			source := &management.ConnectedHunter{HunterId: "edge", SourceStatsReported: proto.Bool(true), PacketReceiptCounters: receipt, Stats: &management.HunterStats{PacketsCaptured: 7, CounterEpoch: "source-owner", CountersSaturated: proto.Bool(false)}}
			status := &management.StatusResponse{Hunters: []*management.ConnectedHunter{source}, ProcessorStats: &management.ProcessorStats{ProcessorId: "receiver", TotalPacketsReceived: 3, TotalPacketsForwarded: 2, PacketWorkCounters: work, UpstreamRoute: &management.RouteStatus{ForwardingCounters: counters}}}
			topology := &management.TopologyResponse{Processor: &management.ProcessorNode{ProcessorId: "receiver", ForwardingCounters: counters, PacketWorkCounters: work, Hunters: []*management.ConnectedHunter{source}, DownstreamProcessors: []*management.ProcessorNode{{ProcessorId: "child", ForwardingCounters: childCounters, PacketWorkCounters: work, Hunters: []*management.ConnectedHunter{source}}}}}
			for _, message := range []proto.Message{status, topology} {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained, "a legacy reader retains additive forwarding metadata, including each child receiver's own epoch")
				restored := message.ProtoReflect().New().Interface()
				require.NoError(t, proto.Unmarshal(retained, restored))
				require.True(t, proto.Equal(message, restored))
			}
			require.True(t, ValidWork(work))
			require.True(t, ValidReceipt(receipt))
			require.EqualValues(t, 3, work.ProcessedPacketProducts)
			require.EqualValues(t, 2, work.UpstreamHandedOffPacketProducts)
			require.EqualValues(t, 11, receipt.AcceptedPacketProducts)
			require.False(t, work.ProcessedSaturated)
			require.False(t, work.UpstreamHandedOffSaturated)
			require.False(t, receipt.CountersSaturated)
			require.Equal(t, "source-owner", source.Stats.CounterEpoch)
			require.False(t, source.Stats.GetCountersSaturated())
			if counters != nil {
				require.False(t, counters.DroppedPacketProductsSaturated)
				require.False(t, counters.CaptureEventLossSaturated)
				require.False(t, counters.AnalysisEventLossSaturated)
				require.False(t, counters.UnsupportedEventLossSaturated)
			}
		})
	}
}

func TestForwardingCounterCloneDetachesFutureMetadata(t *testing.T) {
	require.Nil(t, CloneForwarding(nil))
	original := &management.ForwardingCounters{Version: Version + 1, CounterEpoch: "future-forwarding-owner", DroppedPacketProducts: 7, TransportEventLossSaturated: true}
	original.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) // Future scalar field 100.
	cloned := CloneForwarding(original)
	require.True(t, proto.Equal(original, cloned))
	require.False(t, ValidForwarding(cloned), "clone preservation does not qualify an unsupported future version")
	cloned.CounterEpoch = "mutated"
	cloned.DroppedPacketProducts = 999
	cloned.TransportEventLossSaturated = false
	cloned.ProtoReflect().GetUnknown()[2] = 2
	require.Equal(t, "future-forwarding-owner", original.CounterEpoch)
	require.EqualValues(t, 7, original.DroppedPacketProducts)
	require.True(t, original.TransportEventLossSaturated)
	require.Equal(t, []byte{0xa0, 0x06, 0x01}, []byte(original.ProtoReflect().GetUnknown()))
}
