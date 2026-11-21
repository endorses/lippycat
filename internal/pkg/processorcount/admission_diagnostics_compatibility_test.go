package processorcount

import (
	learned "github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"math"
	"testing"
)

func TestAdmissionDiagnosticsLegacyReadersRetainIndependentOwnerMetadata(t *testing.T) {
	for _, state := range []string{"absent", "empty", "zero", "max", "rules overflow", "metadata overflow", "future"} {
		t.Run(state, func(t *testing.T) {
			meta := func(epoch string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
				}
				m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: state == epoch+" overflow"}
				if state == "empty" {
					m.CounterEpoch = ""
				}
				if state == "future" {
					m.Version = 99
				}
				return m
			}
			rules, metadata := meta("rules"), meta("metadata")
			var value uint64
			if state == "max" || state == "rules overflow" || state == "metadata overflow" {
				value = math.MaxUint64
			}
			source := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), MediaRules: &management.MediaRuleStatus{DiagnosticCounters: rules, CandidateOverflows: value, CapacityRejections: value}, LearnedRules: &management.LearnedRuleStatus{DiagnosticCounters: rules, Expired: value}, RtpEbpf: &management.MediaAdmissionStatus{MetadataCounters: metadata, MetadataSelectedRejected: value, PendingDialogs: 3}}}
			status := &management.StatusResponse{Hunters: []*management.ConnectedHunter{source}, ProcessorStats: &management.ProcessorStats{MediaRules: source.Stats.MediaRules, LearnedRules: source.Stats.LearnedRules, RtpEbpf: source.Stats.RtpEbpf}}
			topology := &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{source}}}}}
			cases := []struct {
				file     protoreflect.FileDescriptor
				remove   map[string][]int32
				messages []proto.Message
			}{
				{management.File_management_proto, map[string][]int32{"MediaRuleStatus": {15, 16, 17}, "LearnedRuleStatus": {20}, "MediaAdmissionStatus": {43, 44}}, []proto.Message{status, topology}},
				{management.File_media_proto, map[string][]int32{"MediaRuleApplication": {8, 9, 10, 11, 12, 13}}, []proto.Message{&management.MediaRuleApplication{DiagnosticCounters: rules, Expired: value, CandidateOverflows: value, CapacityRejections: value}}},
				{learned.File_learned_rules_proto, map[string][]int32{"LearnedRuleApplication": {16}}, []proto.Message{&learned.LearnedRuleApplication{DiagnosticCounters: rules, Expired: value}}},
			}
			for _, c := range cases {
				description := protodesc.ToFileDescriptorProto(c.file)
				for _, m := range description.MessageType {
					var fields []*descriptorpb.FieldDescriptorProto
					for _, f := range m.Field {
						drop := false
						for _, n := range c.remove[m.GetName()] {
							drop = drop || f.GetNumber() == n
						}
						if !drop {
							fields = append(fields, f)
						}
					}
					m.Field = fields
				}
				legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
				require.NoError(t, err)
				for _, message := range c.messages {
					wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
					require.NoError(t, err)
					old := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
					require.NoError(t, proto.Unmarshal(wire, old))
					roundtrip, err := proto.MarshalOptions{Deterministic: true}.Marshal(old)
					require.NoError(t, err)
					restored := message.ProtoReflect().New().Interface()
					require.NoError(t, proto.Unmarshal(roundtrip, restored))
					require.True(t, proto.Equal(message, restored))
				}
			}
			require.Equal(t, state != "absent" && state != "empty" && state != "future", ValidMetadata(rules))
			require.Equal(t, state == "rules overflow", rules.GetCountersSaturated())
			require.Equal(t, state == "metadata overflow", metadata.GetCountersSaturated())
			require.False(t, source.Stats.GetCountersSaturated())
			require.EqualValues(t, 3, source.Stats.RtpEbpf.PendingDialogs)
		})
	}
}
