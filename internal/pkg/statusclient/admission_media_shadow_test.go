package statusclient

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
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

func TestAdmissionMediaShadowJSONPreservesAvailabilityAndIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "media overflow", "shadow overflow"} {
		t.Run(state, func(t *testing.T) {
			admission := mediaShadowStatus(state)
			hunter := &management.ConnectedHunter{SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: admission}, Hunters: []*management.ConnectedHunter{hunter}}
			encoded, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var status StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &status))
			require.True(t, proto.Equal(admission, status.RTPEBPF))
			encoded, err = HuntersToJSON(response.Hunters, false)
			require.NoError(t, err)
			var hunters []HunterJSON
			require.NoError(t, json.Unmarshal(encoded, &hunters))
			require.True(t, proto.Equal(admission, hunters[0].Stats.RTPEBPF))
			require.Equal(t, "capture", hunters[0].Stats.CounterEpoch)
			require.False(t, *hunters[0].Stats.CountersSaturated)
			require.False(t, *hunters[0].SourceStatsReported)
			encoded, err = TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: response.Hunters}}}}, false)
			require.NoError(t, err)
			var topology TopologyNodeJSON
			require.NoError(t, json.Unmarshal(encoded, &topology))
			require.True(t, proto.Equal(admission, topology.DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF))
			valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, processorcount.ValidMetadata(status.RTPEBPF.MediaDiagnosticCounters))
			require.Equal(t, valid, processorcount.ValidMetadata(status.RTPEBPF.ShadowCounters))
			require.Equal(t, state == "media overflow", status.RTPEBPF.MediaDiagnosticCounters.GetCountersSaturated())
			require.Equal(t, state == "shadow overflow", status.RTPEBPF.ShadowCounters.GetCountersSaturated())
			require.False(t, status.RTPEBPF.MetadataCounters.CountersSaturated)
			require.False(t, status.RTPEBPF.EvidenceCounters.CountersSaturated)
			require.False(t, status.RTPEBPF.Scopes[0].ControllerCounters.CountersSaturated)
			response.ProcessorStats.RtpEbpf = &management.MediaAdmissionStatus{}
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var cleared StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &cleared))
			require.Nil(t, cleared.RTPEBPF.MediaDiagnosticCounters)
			require.Nil(t, cleared.RTPEBPF.ShadowCounters)
			response.ProcessorStats.RtpEbpf = nil
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "rtp_ebpf")
		})
	}
}

func TestAdmissionMediaShadowJSONSnapshotsDetachFutureUnknownFields(t *testing.T) {
	value := mediaShadowStatus("future")
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 43)
	for _, message := range []proto.Message{value, value.MediaDiagnosticCounters, value.ShadowCounters} {
		message.ProtoReflect().SetUnknown(unknown)
	}
	hunter := &management.ConnectedHunter{Stats: &management.HunterStats{RtpEbpf: value}}
	direct := hunterToJSON(hunter).Stats.RTPEBPF
	topology := processorNodeToJSON(&management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}).DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF
	value.MediaDiagnosticCounters.CounterEpoch = "mutated"
	value.ShadowCounters.CounterEpoch = "mutated"
	for _, message := range []proto.Message{value, value.MediaDiagnosticCounters, value.ShadowCounters} {
		message.ProtoReflect().SetUnknown(nil)
	}
	for _, snapshot := range []*management.MediaAdmissionStatus{direct, topology} {
		require.Equal(t, "media", snapshot.MediaDiagnosticCounters.CounterEpoch)
		require.Equal(t, "shadow", snapshot.ShadowCounters.CounterEpoch)
		for _, message := range []proto.Message{snapshot, snapshot.MediaDiagnosticCounters, snapshot.ShadowCounters} {
			require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
		}
	}
}
