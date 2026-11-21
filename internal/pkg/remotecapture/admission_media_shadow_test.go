package remotecapture

import (
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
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

func TestAdmissionMediaShadowRemoteTopologyDetachesAndClearsOwners(t *testing.T) {
	admission := mediaShadowStatus("future")
	admission.MediaDiagnosticCounters.CountersSaturated = true
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 43)
	for _, message := range []proto.Message{admission, admission.MediaDiagnosticCounters, admission.ShadowCounters} {
		message.ProtoReflect().SetUnknown(unknown)
	}
	original := &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}}}}}}
	wire, err := proto.Marshal(original)
	require.NoError(t, err)
	var received management.TopologyResponse
	require.NoError(t, proto.Unmarshal(wire, &received))
	hunter := received.Processor.DownstreamProcessors[0].Hunters[0]
	converted := (&Client{}).convertToHunterInfo(hunter)
	cloned := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{converted})[0]
	hunter.Stats.RtpEbpf.MediaDiagnosticCounters.CounterEpoch = "mutated"
	hunter.Stats.RtpEbpf.ShadowCounters.CounterEpoch = "mutated"
	converted.MediaAdmission.MediaDiagnosticCounters.CounterEpoch = "local mutation"
	converted.MediaAdmission.ShadowCounters.CounterEpoch = "local mutation"
	for _, message := range []proto.Message{converted.MediaAdmission, converted.MediaAdmission.MediaDiagnosticCounters, converted.MediaAdmission.ShadowCounters} {
		message.ProtoReflect().SetUnknown(nil)
	}
	require.Equal(t, "media", cloned.MediaAdmission.MediaDiagnosticCounters.CounterEpoch)
	require.Equal(t, "shadow", cloned.MediaAdmission.ShadowCounters.CounterEpoch)
	require.EqualValues(t, 99, cloned.MediaAdmission.MediaDiagnosticCounters.Version)
	require.EqualValues(t, 99, cloned.MediaAdmission.ShadowCounters.Version)
	require.True(t, cloned.MediaAdmission.MediaDiagnosticCounters.CountersSaturated)
	require.False(t, cloned.MediaAdmission.ShadowCounters.CountersSaturated)
	for _, message := range []proto.Message{cloned.MediaAdmission, cloned.MediaAdmission.MediaDiagnosticCounters, cloned.MediaAdmission.ShadowCounters} {
		require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
	}
	require.False(t, *cloned.SourceStatsReported)
	require.False(t, *cloned.CountersSaturated)
	require.Equal(t, "capture", cloned.CounterEpoch)
	require.EqualValues(t, 3, cloned.MediaAdmission.DiagnosticCalls)
	require.EqualValues(t, 7, cloned.MediaAdmission.CorrelationPending)
	require.EqualValues(t, 31, cloned.MediaAdmission.EvidenceKernelLost)
	require.EqualValues(t, 41, cloned.MediaAdmission.Scopes[0].ConfirmedGeneration)
	hunter.Stats.RtpEbpf = &management.MediaAdmissionStatus{Enabled: true}
	cleared := (&Client{}).convertToHunterInfo(hunter)
	require.Nil(t, cleared.MediaAdmission.MediaDiagnosticCounters)
	require.Nil(t, cleared.MediaAdmission.ShadowCounters)
	hunter.Stats.RtpEbpf = nil
	require.Nil(t, (&Client{}).convertToHunterInfo(hunter).MediaAdmission)
}
