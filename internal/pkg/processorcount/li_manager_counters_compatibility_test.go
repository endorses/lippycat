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

func TestLIManagerCountersLegacyReaderRetainsFourIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"LIEncodingStats": 18, "LIStartupSyncStats": 6, "LIReconciliationStats": 13, "LIDefinitionStats": 7}
	for _, message := range description.MessageType {
		if number, ok := removed[message.GetName()]; ok {
			var kept []*descriptorpb.FieldDescriptorProto
			for _, field := range message.Field {
				if protoreflect.FieldNumber(field.GetNumber()) != number {
					kept = append(kept, field)
				}
			}
			message.Field = kept
		}
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for name, number := range removed {
		require.Nil(t, legacy.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number))
		field := management.File_management_proto.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number)
		require.NotNil(t, field)
		want := protoreflect.Name("diagnostic_counters")
		if name == "LIEncodingStats" {
			want = "inherited_counters"
		}
		require.Equal(t, want, field.Name())
	}
	for name, numbers := range map[string][]protoreflect.FieldNumber{"LIEncodingStats": {16, 17}, "LIIRIPolicyStats": {7}, "LIJournalStats": {15}, "LIDeliveryStats": {23}} {
		for _, number := range numbers {
			require.NotNil(t, legacy.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number), "previous owner metadata must remain known")
		}
	}
	for owner, name := range []string{"inherited", "startup", "reconciliation", "definitions"} {
		for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				metadata := func(epoch string) *management.DiagnosticCounterMetadata {
					return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
				}
				encoding := &management.LIEncodingStats{DiagnosticCounters: metadata("encoding"), DirectionCounters: metadata("direction"), InheritedCounters: metadata("inherited"), X2Encoded: 3, DirectionResolvedMedia: 5, RtpOwnershipUnresolved: 7, RtpOwnershipAmbiguous: 11, IdentityInheritanceSuppressed: 13}
				startup := &management.LIStartupSyncStats{DiagnosticCounters: metadata("startup"), State: "succeeded", LastAttempt: "2026-11-21T10:00:00Z", RecoveredAt: "2026-11-21T10:01:00Z"}
				reconciliation := &management.LIReconciliationStats{DiagnosticCounters: metadata("reconciliation"), Source: "periodic", State: "partial", LastAttempt: "2026-11-21T11:00:00Z", TaskFailures: 33, DestinationFailures: 2, TotalFailures: 35, FailuresTruncated: 3, TaskOrphanRemovalSuppressed: true, DestinationOrphanRemovalSuppressed: true}
				for i := range 32 {
					reconciliation.Failures = append(reconciliation.Failures, &management.LIReconciliationFailure{Kind: "task", Category: "application_failed", EntryIndex: int32(i), Uuid: "00000000-0000-0000-0000-000000000001"})
				}
				definitions := &management.LIDefinitionStats{DiagnosticCounters: metadata("definitions"), Incomplete: 17, PullOnly: 19, Conflicts: 23, UnknownWindows: 29, OpenEnded: 31}
				slots := []**management.DiagnosticCounterMetadata{&encoding.InheritedCounters, &startup.DiagnosticCounters, &reconciliation.DiagnosticCounters, &definitions.DiagnosticCounters}
				slot := slots[owner]
				switch state {
				case "absent":
					*slot = nil
				case "empty":
					*slot = &management.DiagnosticCounterMetadata{}
				case "empty epoch":
					(*slot).CounterEpoch = ""
				case "future":
					(*slot).Version, (*slot).CountersSaturated = 99, true
				case "overflow":
					(*slot).CountersSaturated = true
				}
				if state == "exact maximum" || state == "overflow" {
					encoding.InheritedProvenanceRejected, startup.Attempts = math.MaxUint64, math.MaxUint64
					reconciliation.Attempts, reconciliation.WarningsSuppressed = math.MaxUint64, math.MaxUint64
					definitions.Repairs = math.MaxUint64
				}
				unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 37)
				for _, m := range []proto.Message{encoding, startup, reconciliation, definitions, reconciliation.Failures[0]} {
					m.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
				}
				for _, slot := range slots {
					if *slot != nil {
						(*slot).ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
					}
				}
				source := &management.ConnectedHunter{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false), PacketsCaptured: 41}}
				response := &management.StatusResponse{Hunters: []*management.ConnectedHunter{source}, ProcessorStats: &management.ProcessorStats{LiEncoding: encoding, LiStartupSync: startup, LiReconciliation: reconciliation, LiDefinitions: definitions, LiIriPolicy: &management.LIIRIPolicyStats{DiagnosticCounters: metadata("policy"), Suppressed: 43}, LiDelivery: &management.LIDeliveryStats{DiagnosticCounters: metadata("client"), X2Journal: &management.LIJournalStats{DiagnosticCounters: metadata("journal"), Held: 47}}, PacketWorkCounters: &management.PacketWorkCounters{Version: 1, CounterEpoch: "work", ProcessedPacketProducts: 53}}}
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(response)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName("StatusResponse"))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				// Protobuf writes unknown additions after known fields. These four
				// additions are the final known fields in their respective messages.
				require.Equal(t, wire, retained)
				var got management.StatusResponse
				require.NoError(t, proto.Unmarshal(retained, &got))
				require.True(t, proto.Equal(response, &got))
				second, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, retained, second)
				s := got.ProcessorStats
				for i, m := range []*management.DiagnosticCounterMetadata{s.LiEncoding.InheritedCounters, s.LiStartupSync.DiagnosticCounters, s.LiReconciliation.DiagnosticCounters, s.LiDefinitions.DiagnosticCounters} {
					require.Equal(t, i != owner || state == "zero" || state == "exact maximum" || state == "overflow", ValidMetadata(m))
					require.Equal(t, i == owner && (state == "future" || state == "overflow"), m.GetCountersSaturated())
				}
				for _, m := range []*management.DiagnosticCounterMetadata{s.LiEncoding.DiagnosticCounters, s.LiEncoding.DirectionCounters, s.LiIriPolicy.DiagnosticCounters, s.LiDelivery.DiagnosticCounters, s.LiDelivery.X2Journal.DiagnosticCounters} {
					require.True(t, ValidMetadata(m))
					require.False(t, m.CountersSaturated)
				}
				require.Len(t, s.LiReconciliation.Failures, 32)
				require.EqualValues(t, 35, s.LiReconciliation.TotalFailures)
				require.EqualValues(t, 3, s.LiReconciliation.FailuresTruncated)
				require.EqualValues(t, 31, s.LiDefinitions.OpenEnded)
				require.EqualValues(t, 47, s.LiDelivery.X2Journal.Held)
				require.Equal(t, "source", got.Hunters[0].Stats.CounterEpoch)
				require.False(t, got.Hunters[0].Stats.GetCountersSaturated())
				require.False(t, got.Hunters[0].GetSourceStatsReported())
				require.False(t, s.PacketWorkCounters.ProcessedSaturated)
			})
		}
	}
}
