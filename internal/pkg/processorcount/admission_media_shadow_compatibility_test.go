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

func mediaShadowStatus(state string) *management.MediaAdmissionStatus {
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
	return &management.MediaAdmissionStatus{
		MediaDiagnosticCounters: metadata("media"), ShadowCounters: metadata("shadow"),
		AttributedMediaPackets: count, DiagnosticTrackingRejected: count, MissingMediaAlerts: count, DiagnosticAttributionDropped: count,
		SampledPreSelection: count, SampledPublicationWindow: count, SampledRejectedAfterPublication: count, SampledAdmitted: count,
		SampledIncomplete: count, SampledAmbiguous: count, SampledIdentityUnavailable: count, SampledLate: count, CorrelationTrackingRejected: count,
		DiagnosticCalls: 3, SelectedAnsweredWithoutMedia: 5, CorrelationPending: 7, MediaExpectationUnknown: 11, MediaExpectationInactive: 13,
		DiagnosticObservationUncertain: 17, ShadowSampleEvery: 19, EvidenceRetained: 23, EvidenceCapacity: 29, EvidenceKernelLost: 31, EvidenceClockReadErrors: 37,
		MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"},
		EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "evidence"},
		Scopes:           []*management.MediaAdmissionScope{{Domain: 2, ConfirmedGeneration: 41, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}}},
	}
}

func TestAdmissionMediaShadowLegacyReaderRetainsIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	for _, message := range description.MessageType {
		if message.GetName() != "MediaAdmissionStatus" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetNumber() != 46 && field.GetNumber() != 47 {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for _, number := range []protoreflect.FieldNumber{46, 47} {
		require.Nil(t, legacy.Messages().ByName("MediaAdmissionStatus").Fields().ByNumber(number))
	}
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "media overflow", "shadow overflow"} {
		t.Run(state, func(t *testing.T) {
			admission := mediaShadowStatus(state)
			hunter := &management.ConnectedHunter{SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}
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
			valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, ValidMetadata(admission.MediaDiagnosticCounters))
			require.Equal(t, valid, ValidMetadata(admission.ShadowCounters))
			require.Equal(t, state == "media overflow", admission.MediaDiagnosticCounters.GetCountersSaturated())
			require.Equal(t, state == "shadow overflow", admission.ShadowCounters.GetCountersSaturated())
			require.False(t, hunter.Stats.GetCountersSaturated())
			require.False(t, admission.MetadataCounters.CountersSaturated)
			require.False(t, admission.EvidenceCounters.CountersSaturated)
			require.False(t, admission.Scopes[0].ControllerCounters.CountersSaturated)
			require.EqualValues(t, 3, admission.DiagnosticCalls)
			require.EqualValues(t, 7, admission.CorrelationPending)
			require.EqualValues(t, 19, admission.ShadowSampleEvery)
			require.EqualValues(t, 31, admission.EvidenceKernelLost)
			require.EqualValues(t, 41, admission.Scopes[0].ConfirmedGeneration)
		})
	}
}
