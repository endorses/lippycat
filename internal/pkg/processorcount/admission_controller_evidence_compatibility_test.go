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

func TestAdmissionControllerEvidenceLegacyReaderRetainsIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"MediaAdmissionStatus": 45, "MediaAdmissionScope": 25}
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
	for _, state := range []string{"absent", "empty epoch", "future", "zero", "exact maximum", "evidence overflow", "controller overflow"} {
		t.Run(state, func(t *testing.T) {
			meta := func(epoch string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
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
			var value uint64
			if state == "exact maximum" || state == "evidence overflow" || state == "controller overflow" {
				value = math.MaxUint64
			}
			evidence, controller := meta("evidence"), meta("controller")
			admission := &management.MediaAdmissionStatus{EvidenceCounters: evidence, EvidenceReceived: value, EvidenceOverwritten: value, EvidenceMalformed: value, EvidenceReadErrors: value, EvidenceRetained: 3, EvidenceCapacity: 8, EvidenceIncomplete: true, EvidenceKernelLost: 11, EvidenceClockReadErrors: 13, MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}, Scopes: []*management.MediaAdmissionScope{{Domain: 7, ControllerCounters: controller, UpdateErrors: value, ControlErrors: value, Recoveries: value, StaleUpdates: value, ConfirmedGeneration: 17, Owners: 5, DecisionCounters: []uint64{19}}, {Domain: 8, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-controller"}}}}
			hunter := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}
			for _, message := range []proto.Message{&management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: admission}, Hunters: []*management.ConnectedHunter{hunter}}, &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}}} {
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
			valid := state != "absent" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, ValidMetadata(evidence))
			require.Equal(t, valid, ValidMetadata(controller))
			require.Equal(t, state == "evidence overflow", evidence.GetCountersSaturated())
			require.Equal(t, state == "controller overflow", controller.GetCountersSaturated())
			require.False(t, hunter.Stats.GetCountersSaturated())
			require.False(t, admission.MetadataCounters.CountersSaturated)
			require.EqualValues(t, 17, admission.Scopes[0].ConfirmedGeneration)
			require.EqualValues(t, 19, admission.Scopes[0].DecisionCounters[0])
			require.EqualValues(t, 3, admission.EvidenceRetained)
		})
	}
}
