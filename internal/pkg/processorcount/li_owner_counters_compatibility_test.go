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

func TestLIOwnerCountersLegacyReaderRetainsAllIndependentLifetimes(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]map[protoreflect.FieldNumber]string{
		"LIEncodingStats":  {16: "diagnostic_counters", 17: "direction_counters"},
		"LIIRIPolicyStats": {7: "diagnostic_counters"},
		"LIJournalStats":   {15: "diagnostic_counters"},
	}
	for _, message := range description.MessageType {
		if fields, ok := removed[message.GetName()]; ok {
			var kept []*descriptorpb.FieldDescriptorProto
			for _, field := range message.Field {
				if _, remove := fields[protoreflect.FieldNumber(field.GetNumber())]; !remove {
					kept = append(kept, field)
				}
			}
			message.Field = kept
		}
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for message, fields := range removed {
		for number, name := range fields {
			require.Nil(t, legacy.Messages().ByName(protoreflect.Name(message)).Fields().ByNumber(number))
			actual := management.File_management_proto.Messages().ByName(protoreflect.Name(message)).Fields().ByNumber(number)
			require.NotNil(t, actual)
			require.Equal(t, protoreflect.Name(name), actual.Name())
		}
	}
	for message, numbers := range map[string][]protoreflect.FieldNumber{"LIDeliveryStats": {23}, "LIDestinationDeliveryStats": {37, 38}, "LIInterfaceKeepaliveStats": {13}} {
		for _, number := range numbers {
			require.NotNil(t, legacy.Messages().ByName(protoreflect.Name(message)).Fields().ByNumber(number))
		}
	}
	for owner, name := range []string{"encoding", "direction", "policy", "x2 journal", "x3 journal"} {
		for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				metadata := func(epoch string) *management.DiagnosticCounterMetadata {
					return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
				}
				encoding := &management.LIEncodingStats{DiagnosticCounters: metadata("encoding"), DirectionCounters: metadata("direction"), RtpOwnershipUnresolved: 3, RtpOwnershipAmbiguous: 5, IdentityInheritanceSuppressed: 7, InheritedProvenanceRejected: 11}
				policy := &management.LIIRIPolicyStats{DiagnosticCounters: metadata("policy"), Objects: 13, Policies: 17, Rules: 19, ConfirmedObjects: 23}
				x2 := &management.LIJournalStats{DiagnosticCounters: metadata("x2-journal"), Bytes: 29, Pending: 31, Retained: 37, Storage: &management.StorageStatus{State: "ready"}}
				x3 := &management.LIJournalStats{DiagnosticCounters: metadata("x3-journal"), Held: 41, ReplayPending: 43}
				slots := []**management.DiagnosticCounterMetadata{&encoding.DiagnosticCounters, &encoding.DirectionCounters, &policy.DiagnosticCounters, &x2.DiagnosticCounters, &x3.DiagnosticCounters}
				slot := slots[owner]
				switch state {
				case "absent":
					*slot = nil
				case "empty":
					*slot = &management.DiagnosticCounterMetadata{}
				case "empty epoch":
					(*slot).CounterEpoch = ""
				case "future":
					(*slot).Version = 99
					(*slot).CountersSaturated = true
				case "overflow":
					(*slot).CountersSaturated = true
				}
				var count uint64
				if state == "exact maximum" || state == "overflow" {
					count = math.MaxUint64
				}
				encoding.X2Encoded, encoding.X2Errors, encoding.X2Skipped, encoding.X3Encoded, encoding.X3Errors, encoding.X3Skipped, encoding.NoEncoder, encoding.X3FinalizedOrStaleSuppressed, encoding.X3BufferedDiscarded = count, count, count, count, count, count, count, count, count
				encoding.DirectionResolvedMedia, encoding.DirectionUnknownRtp = count, count
				policy.Suppressed, policy.EvaluationErrors = count, count
				for _, journal := range []*management.LIJournalStats{x2, x3} {
					journal.Rejected, journal.Uncertain, journal.Expired, journal.Revoked = count, count, count, count
				}
				destination := &management.LIDestinationDeliveryStats{DiagnosticCounters: metadata("queue"), ConnectionCounters: metadata("connection"), X2Keepalive: &management.LIInterfaceKeepaliveStats{DiagnosticCounters: metadata("keepalive-x2"), LastAckUnixMs: 47}, X3Keepalive: &management.LIInterfaceKeepaliveStats{DiagnosticCounters: metadata("keepalive-x3")}, DroppedByReason: map[string]uint64{"expired": 53}, X3InFlightBytes: 59}
				delivery := &management.LIDeliveryStats{DiagnosticCounters: metadata("client"), X2Journal: x2, X3Journal: x3, Destinations: map[string]*management.LIDestinationDeliveryStats{"current": destination}}
				messages := []proto.Message{encoding, policy, x2, x3, delivery, destination, x2.Storage}
				for _, slot := range slots {
					if *slot != nil {
						messages = append(messages, *slot)
					}
				}
				for _, m := range messages {
					m.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 61))
				}
				response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiEncoding: encoding, LiIriPolicy: policy, LiDelivery: delivery, PacketWorkCounters: &management.PacketWorkCounters{Version: 1, CounterEpoch: "work"}}, Hunters: []*management.ConnectedHunter{{Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false)}}}}
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(response)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName("StatusResponse"))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained)
				var restored management.StatusResponse
				require.NoError(t, proto.Unmarshal(retained, &restored))
				require.True(t, proto.Equal(response, &restored))
				p := restored.ProcessorStats
				for i, m := range []*management.DiagnosticCounterMetadata{p.LiEncoding.DiagnosticCounters, p.LiEncoding.DirectionCounters, p.LiIriPolicy.DiagnosticCounters, p.LiDelivery.X2Journal.DiagnosticCounters, p.LiDelivery.X3Journal.DiagnosticCounters} {
					valid := i != owner || state == "zero" || state == "exact maximum" || state == "overflow"
					require.Equal(t, valid, ValidMetadata(m))
					require.Equal(t, i == owner && (state == "future" || state == "overflow"), m.GetCountersSaturated())
				}
				got := p.LiDelivery.Destinations["current"]
				for _, m := range []*management.DiagnosticCounterMetadata{p.LiDelivery.DiagnosticCounters, got.DiagnosticCounters, got.ConnectionCounters, got.X2Keepalive.DiagnosticCounters, got.X3Keepalive.DiagnosticCounters} {
					require.True(t, ValidMetadata(m))
					require.False(t, m.CountersSaturated)
				}
				require.EqualValues(t, 3, p.LiEncoding.RtpOwnershipUnresolved)
				require.EqualValues(t, 11, p.LiEncoding.InheritedProvenanceRejected)
				require.EqualValues(t, 13, p.LiIriPolicy.Objects)
				require.EqualValues(t, 31, p.LiDelivery.X2Journal.Pending)
				require.EqualValues(t, 41, p.LiDelivery.X3Journal.Held)
				require.EqualValues(t, 59, got.X3InFlightBytes)
				require.Equal(t, "source", restored.Hunters[0].Stats.CounterEpoch)
				require.False(t, restored.Hunters[0].Stats.GetCountersSaturated())
				require.False(t, p.PacketWorkCounters.ProcessedSaturated)
			})
		}
	}
}
