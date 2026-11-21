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

func TestLIConnectionCountersLegacyReaderRetainsAllIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"LIDestinationDeliveryStats": 38, "LIInterfaceKeepaliveStats": 13}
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
		field := management.File_management_proto.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number)
		require.NotNil(t, field)
		want := "diagnostic_counters"
		if name == "LIDestinationDeliveryStats" {
			want = "connection_counters"
		}
		require.Equal(t, protoreflect.Name(want), field.Name())
	}
	// The older descriptor keeps the immediately preceding client/queue metadata.
	require.NotNil(t, legacy.Messages().ByName("LIDeliveryStats").Fields().ByNumber(23))
	require.NotNil(t, legacy.Messages().ByName("LIDestinationDeliveryStats").Fields().ByNumber(37))
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "connection overflow", "x2 overflow", "x3 overflow", "mixed"} {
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
				if state == "future" || (state == "mixed" && owner == "x3") {
					m.Version = 99
				}
				m.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7))
				return m
			}
			var count uint64
			if state == "exact maximum" || state == "connection overflow" || state == "x2 overflow" || state == "x3 overflow" {
				count = math.MaxUint64
			}
			keepalive := func(owner string) *management.LIInterfaceKeepaliveStats {
				return &management.LIInterfaceKeepaliveStats{DiagnosticCounters: metadata(owner), Enabled: true, IntervalMs: 3, TimeoutMs: 5, LastProbeUnixMs: 7, LastAckUnixMs: 11, AckAgeMs: 13, Sent: count, Acknowledged: count, Timeouts: count, Disconnected: count, Reconnected: count, ReconnectReason: "control timeout"}
			}
			queue := &management.LIDestinationDeliveryStats{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "queue", CountersSaturated: false}, ConnectionCounters: metadata("connection"), ConnectAttempts: count, ConnectFailures: count, WriteErrors: count, X2Keepalive: keepalive("x2"), X3Keepalive: keepalive("x3"), X2Connections: 17, X3Connections: 19, X2QueueDepth: 23, X3InFlightBytes: 29, DroppedByReason: map[string]uint64{"expired": 31}}
			value := &management.LIDeliveryStats{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "client"}, X2EnqueueCalls: 37, QueueDepth: 41, X2Journal: &management.LIJournalStats{Pending: 43}, Destinations: map[string]*management.LIDestinationDeliveryStats{"current": queue, "other": {ConnectionCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other"}, X2Keepalive: &management.LIInterfaceKeepaliveStats{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "future"}}}, "older": {X3Connections: 47}}}
			for _, m := range []proto.Message{value, queue, queue.X2Keepalive, queue.X3Keepalive} {
				m.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 102, protowire.VarintType), 53))
			}
			message := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiDelivery: value, PacketWorkCounters: &management.PacketWorkCounters{Version: 1, CounterEpoch: "work", ProcessedPacketProducts: 59}}, Hunters: []*management.ConnectedHunter{{Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false)}}}}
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
			got := restored.ProcessorStats.LiDelivery.Destinations["current"]
			valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
			for i, m := range []*management.DiagnosticCounterMetadata{got.ConnectionCounters, got.X2Keepalive.DiagnosticCounters, got.X3Keepalive.DiagnosticCounters} {
				require.Equal(t, valid && !(state == "mixed" && i == 2), ValidMetadata(m))
				require.Equal(t, state == []string{"connection overflow", "x2 overflow", "x3 overflow"}[i], m.GetCountersSaturated())
			}
			require.True(t, ValidMetadata(restored.ProcessorStats.LiDelivery.DiagnosticCounters))
			require.True(t, ValidMetadata(got.DiagnosticCounters))
			require.Equal(t, "client", restored.ProcessorStats.LiDelivery.DiagnosticCounters.CounterEpoch)
			require.Equal(t, "queue", got.DiagnosticCounters.CounterEpoch)
			require.False(t, got.DiagnosticCounters.CountersSaturated)
			require.EqualValues(t, 29, got.X3InFlightBytes)
			require.EqualValues(t, 43, restored.ProcessorStats.LiDelivery.X2Journal.Pending)
			require.EqualValues(t, 17, got.X2Connections)
			require.EqualValues(t, 11, got.X3Keepalive.LastAckUnixMs)
			require.Equal(t, "control timeout", got.X2Keepalive.ReconnectReason)
			require.Nil(t, restored.ProcessorStats.LiDelivery.Destinations["older"].ConnectionCounters)
			require.Equal(t, "source", restored.Hunters[0].Stats.CounterEpoch)
			require.False(t, restored.Hunters[0].Stats.GetCountersSaturated())
			require.False(t, restored.ProcessorStats.PacketWorkCounters.ProcessedSaturated)
		})
	}
}
