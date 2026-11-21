package processorcount

import (
	"math"
	"strings"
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

func signalingClockStatus(state string) *management.MediaAdmissionStatus {
	metadata := func(epoch string) *management.DiagnosticCounterMetadata {
		if state == "absent" {
			return nil
		}
		if state == "empty" {
			return &management.DiagnosticCounterMetadata{}
		}
		m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: state == epoch+" overflow"}
		if state == "empty epoch" {
			m.CounterEpoch = ""
		}
		if state == "future" {
			m.Version = 99
		}
		return m
	}
	var count uint64
	if state == "exact maximum" || strings.HasSuffix(state, " overflow") {
		count = math.MaxUint64
	}
	return &management.MediaAdmissionStatus{ClockCounters: metadata("clock"), EvidenceClockReadErrors: count, EvidenceKernelLost: 3, EvidenceRetained: 5, EvidenceCapacity: 7,
		MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}, EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "evidence"}, MediaDiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "media"}, ShadowCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "shadow"},
		Scopes: []*management.MediaAdmissionScope{{Domain: 2, State: "enforcing", ConfirmedGeneration: 11, DecisionCounters: []uint64{13}, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}, Uncertainty: &management.MediaAdmissionUncertainty{DiagnosticCounters: metadata("signaling"), UnknownCalls: 17, ConflictingHeaders: 19, FaultyPrack: 23, PartialSdp: 29, DelayedOffer: 31, ForkAmbiguity: 37, EvidenceLoss: 41, IdenticalDuplicates: count, ConflictingDuplicates: count, MalformedRseq: count, MalformedRack: count, ReplayUnrecorded: count, ReplayGuards: 43, ReplayGuardCapacity: 47, ReplayGuardBytes: 53, ReplayGuardByteLimit: 59, ReplayWindowNs: 61000000000, ReplayDegradedNs: 67000000000}},
			{Domain: 3, State: "degraded-closed", Uncertainty: &management.MediaAdmissionUncertainty{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-signaling"}}}},
	}
}

func TestAdmissionSignalingClockLegacyReaderRetainsIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"MediaAdmissionStatus": 48, "MediaAdmissionUncertainty": 19}
	for _, message := range description.MessageType {
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if protoreflect.FieldNumber(field.GetNumber()) != removed[message.GetName()] {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for name, number := range removed {
		require.Nil(t, legacy.Messages().ByName(protoreflect.Name(name)).Fields().ByNumber(number))
	}
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "signaling overflow", "clock overflow"} {
		t.Run(state, func(t *testing.T) {
			value := signalingClockStatus(state)
			hunter := &management.ConnectedHunter{SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: value}}
			for _, message := range []proto.Message{&management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: value}, Hunters: []*management.ConnectedHunter{hunter}}, &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}}} {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained)
				restored := message.ProtoReflect().New().Interface()
				require.NoError(t, proto.Unmarshal(retained, restored))
				require.True(t, proto.Equal(message, restored))
			}
			valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, ValidMetadata(value.ClockCounters))
			require.Equal(t, valid, ValidMetadata(value.Scopes[0].Uncertainty.DiagnosticCounters))
			require.Equal(t, state == "clock overflow", value.ClockCounters.GetCountersSaturated())
			require.Equal(t, state == "signaling overflow", value.Scopes[0].Uncertainty.DiagnosticCounters.GetCountersSaturated())
			require.False(t, hunter.Stats.GetCountersSaturated())
			for _, metadata := range []*management.DiagnosticCounterMetadata{value.MetadataCounters, value.EvidenceCounters, value.MediaDiagnosticCounters, value.ShadowCounters, value.Scopes[0].ControllerCounters, value.Scopes[1].Uncertainty.DiagnosticCounters} {
				require.False(t, metadata.CountersSaturated)
			}
			require.EqualValues(t, 11, value.Scopes[0].ConfirmedGeneration)
			require.EqualValues(t, 13, value.Scopes[0].DecisionCounters[0])
			require.EqualValues(t, 17, value.Scopes[0].Uncertainty.UnknownCalls)
			require.EqualValues(t, 43, value.Scopes[0].Uncertainty.ReplayGuards)
			require.EqualValues(t, 67000000000, value.Scopes[0].Uncertainty.ReplayDegradedNs)
		})
	}
}
