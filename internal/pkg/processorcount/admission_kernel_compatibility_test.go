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

func TestAdmissionKernelLegacyReaderRetainsMapMetadataIndependently(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]protoreflect.FieldNumber{"MediaAdmissionStatus": 49, "MediaAdmissionScope": 26}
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
		fields := legacy.Messages().ByName(protoreflect.Name(name)).Fields()
		require.Nil(t, fields.ByNumber(number))
		require.NotNil(t, fields.ByNumber(number-1), "preceding independent owner remains known")
	}
	for _, state := range []string{"absent", "empty epoch", "future", "zero", "exact maximum", "decision overflow", "loss overflow"} {
		t.Run(state, func(t *testing.T) {
			meta := func(group string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
				}
				m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "kernel-map-set", CountersSaturated: state == group+" overflow"}
				if state == "empty epoch" {
					m.CounterEpoch = ""
				}
				if state == "future" {
					m.Version = 99
				}
				m.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 19, protowire.VarintType), 7))
				return m
			}
			var value uint64
			if state == "exact maximum" || state == "decision overflow" || state == "loss overflow" {
				value = math.MaxUint64
			}
			decision, loss := meta("decision"), meta("loss")
			admission := &management.MediaAdmissionStatus{
				KernelLossCounters: loss, EvidenceKernelLost: value,
				EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "reader"},
				ClockCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "clock"},
				EvidenceReceived: 11, EvidenceClockReadErrors: 13, EvidenceRetained: 3, EvidenceCapacity: 8,
				Scopes: []*management.MediaAdmissionScope{
					{Domain: 7, KernelCounters: decision, DecisionCounters: []uint64{value, 0}, ConfirmedGeneration: 17, Owners: 5,
						ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}},
					{Domain: 8, KernelCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "kernel-map-set"}, DecisionCounters: []uint64{0, 0}},
				},
			}
			hunter := &management.ConnectedHunter{HunterId: "edge", Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}
			for _, message := range []proto.Message{
				&management.HunterHeartbeat{HunterId: "edge", Stats: hunter.Stats},
				&management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: admission}, Hunters: []*management.ConnectedHunter{hunter}},
				&management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}},
			} {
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
			require.Equal(t, valid, ValidMetadata(decision))
			require.Equal(t, valid, ValidMetadata(loss))
			require.Equal(t, state == "decision overflow", decision.GetCountersSaturated())
			require.Equal(t, state == "loss overflow", loss.GetCountersSaturated())
			require.False(t, admission.Scopes[1].KernelCounters.CountersSaturated)
			require.False(t, admission.EvidenceCounters.CountersSaturated)
			require.False(t, admission.ClockCounters.CountersSaturated)
			require.False(t, admission.Scopes[0].ControllerCounters.CountersSaturated)
			require.False(t, hunter.Stats.GetCountersSaturated())
		})
	}
}
