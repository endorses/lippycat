package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestLIDeliveryCountersLegacyReaderRetainsIndependentMetadata(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"LIDeliveryStats": 23, "LIDestinationDeliveryStats": 37}
	for _, message := range description.MessageType {
		if number, ok := removed[message.GetName()]; ok {
			var fields []*descriptorpb.FieldDescriptorProto
			for _, field := range message.Field {
				if protoreflect.FieldNumber(field.GetNumber()) != number {
					fields = append(fields, field)
				}
			}
			message.Field = fields
		}
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for name, number := range removed {
		require.Nil(t, legacy.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number))
		require.Equal(t, number, management.File_management_proto.Messages().ByName(protoreflect.Name(name)).Fields().ByName("diagnostic_counters").Number())
	}
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "client overflow", "queue overflow", "mixed"} {
		t.Run(state, func(t *testing.T) {
			metadata := func(owner string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
				}
				if state == "empty" {
					return &management.DiagnosticCounterMetadata{}
				}
				m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: owner, CountersSaturated: state == owner+" overflow"}
				if state == "empty epoch" {
					m.CounterEpoch = ""
				}
				if state == "future" || (state == "mixed" && owner == "queue") {
					m.Version = 99
				}
				unknown := protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 7)
				m.ProtoReflect().SetUnknown(unknown)
				return m
			}
			var count uint64
			if state == "exact maximum" || state == "client overflow" || state == "queue overflow" {
				count = math.MaxUint64
			}
			queue := &management.LIDestinationDeliveryStats{DiagnosticCounters: metadata("queue"), X2Written: count, X3Dropped: count, DroppedBytes: count, DroppedByReason: map[string]uint64{"expired": count}, X2QueueDepth: 3, X2QueueBytes: 5, X3InFlightBytes: 7, X2Keepalive: &management.LIInterfaceKeepaliveStats{Acknowledged: 11}}
			value := &management.LIDeliveryStats{DiagnosticCounters: metadata("client"), X2EnqueueCalls: count, X3Written: count, X3Dropped: count, Retries: count, QueueDepth: 13, PhysicalQueueBytes: 17, X2Journal: &management.LIJournalStats{Bytes: 19, Pending: 23}, Destinations: map[string]*management.LIDestinationDeliveryStats{"queue": queue, "legacy": {X3QueueDepth: 29}, "future": {DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "other", CountersSaturated: true}}}}
			unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 31)
			value.ProtoReflect().SetUnknown(unknown)
			queue.ProtoReflect().SetUnknown(unknown)
			message := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiDelivery: value, PacketWorkCounters: &management.PacketWorkCounters{Version: 1, CounterEpoch: "work", ProcessedPacketProducts: 37}}, Hunters: []*management.ConnectedHunter{{Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false)}}}}
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
			require.NoError(t, err)
			older := dynamicpb.NewMessage(legacy.Messages().ByName("StatusResponse"))
			require.NoError(t, proto.Unmarshal(wire, older))
			retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, retained)
			var restored management.StatusResponse
			require.NoError(t, proto.Unmarshal(retained, &restored))
			require.True(t, proto.Equal(message, &restored))
			valid := state == "zero" || state == "exact maximum" || state == "client overflow" || state == "queue overflow" || state == "mixed"
			require.Equal(t, valid, ValidMetadata(value.DiagnosticCounters))
			require.Equal(t, valid && state != "mixed", ValidMetadata(queue.DiagnosticCounters))
			require.Equal(t, state == "client overflow", value.GetDiagnosticCounters().GetCountersSaturated())
			require.Equal(t, state == "queue overflow", queue.GetDiagnosticCounters().GetCountersSaturated())
			require.EqualValues(t, 7, restored.ProcessorStats.LiDelivery.Destinations["queue"].X3InFlightBytes)
			require.EqualValues(t, 23, restored.ProcessorStats.LiDelivery.X2Journal.Pending)
			require.Equal(t, "source", restored.Hunters[0].Stats.CounterEpoch)
			require.False(t, restored.Hunters[0].Stats.GetCountersSaturated())
			require.False(t, restored.ProcessorStats.PacketWorkCounters.ProcessedSaturated)
		})
	}
}
