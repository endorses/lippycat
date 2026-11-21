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

func TestAdmissionSignalingClockJSONPreservesIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "signaling overflow", "clock overflow"} {
		t.Run(state, func(t *testing.T) {
			value := signalingClockStatus(state)
			hunter := &management.ConnectedHunter{SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: value}}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: value}, Hunters: []*management.ConnectedHunter{hunter}}
			encoded, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var status StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &status))
			require.True(t, proto.Equal(value, status.RTPEBPF))
			encoded, err = HuntersToJSON(response.Hunters, false)
			require.NoError(t, err)
			var hunters []HunterJSON
			require.NoError(t, json.Unmarshal(encoded, &hunters))
			require.True(t, proto.Equal(value, hunters[0].Stats.RTPEBPF))
			require.Equal(t, "capture", hunters[0].Stats.CounterEpoch)
			require.False(t, *hunters[0].Stats.CountersSaturated)
			require.False(t, *hunters[0].SourceStatsReported)
			encoded, err = TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: response.Hunters}}}}, false)
			require.NoError(t, err)
			var topology TopologyNodeJSON
			require.NoError(t, json.Unmarshal(encoded, &topology))
			require.True(t, proto.Equal(value, topology.DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF))
			valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, processorcount.ValidMetadata(status.RTPEBPF.ClockCounters))
			require.Equal(t, valid, processorcount.ValidMetadata(status.RTPEBPF.Scopes[0].Uncertainty.DiagnosticCounters))
			require.Equal(t, state == "clock overflow", status.RTPEBPF.ClockCounters.GetCountersSaturated())
			require.Equal(t, state == "signaling overflow", status.RTPEBPF.Scopes[0].Uncertainty.DiagnosticCounters.GetCountersSaturated())
			response.ProcessorStats.RtpEbpf = &management.MediaAdmissionStatus{Scopes: []*management.MediaAdmissionScope{{Uncertainty: &management.MediaAdmissionUncertainty{}}}}
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var cleared StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &cleared))
			require.Nil(t, cleared.RTPEBPF.ClockCounters)
			require.Nil(t, cleared.RTPEBPF.Scopes[0].Uncertainty.DiagnosticCounters)
			response.ProcessorStats.RtpEbpf = nil
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "rtp_ebpf")
		})
	}
}

func TestAdmissionSignalingClockJSONSnapshotsDetachFutureUnknownFields(t *testing.T) {
	value := signalingClockStatus("future")
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 71)
	messages := []proto.Message{value, value.ClockCounters, value.Scopes[0], value.Scopes[0].Uncertainty, value.Scopes[0].Uncertainty.DiagnosticCounters}
	for _, message := range messages {
		message.ProtoReflect().SetUnknown(unknown)
	}
	hunter := &management.ConnectedHunter{Stats: &management.HunterStats{RtpEbpf: value}}
	direct := hunterToJSON(hunter).Stats.RTPEBPF
	topology := processorNodeToJSON(&management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}).DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF
	value.ClockCounters.CounterEpoch = "mutated"
	value.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch = "mutated"
	for _, message := range messages {
		message.ProtoReflect().SetUnknown(nil)
	}
	for _, snapshot := range []*management.MediaAdmissionStatus{direct, topology} {
		require.Equal(t, "clock", snapshot.ClockCounters.CounterEpoch)
		require.Equal(t, "signaling", snapshot.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch)
		for _, message := range []proto.Message{snapshot, snapshot.ClockCounters, snapshot.Scopes[0], snapshot.Scopes[0].Uncertainty, snapshot.Scopes[0].Uncertainty.DiagnosticCounters} {
			require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
		}
	}
}
