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

func TestAdmissionSignalingClockRemoteTopologyDetachesAndClears(t *testing.T) {
	value := signalingClockStatus("future")
	value.ClockCounters.CountersSaturated = true
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 71)
	for _, message := range []proto.Message{value, value.ClockCounters, value.Scopes[0], value.Scopes[0].Uncertainty, value.Scopes[0].Uncertainty.DiagnosticCounters} {
		message.ProtoReflect().SetUnknown(unknown)
	}
	original := &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: value}}}}}}}
	wire, err := proto.Marshal(original)
	require.NoError(t, err)
	var received management.TopologyResponse
	require.NoError(t, proto.Unmarshal(wire, &received))
	hunter := received.Processor.DownstreamProcessors[0].Hunters[0]
	converted := (&Client{}).convertToHunterInfo(hunter)
	cloned := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{converted})[0]
	hunter.Stats.RtpEbpf.ClockCounters.CounterEpoch = "mutated"
	hunter.Stats.RtpEbpf.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch = "mutated"
	converted.MediaAdmission.ClockCounters.CounterEpoch = "local mutation"
	converted.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch = "local mutation"
	for _, message := range []proto.Message{converted.MediaAdmission, converted.MediaAdmission.ClockCounters, converted.MediaAdmission.Scopes[0], converted.MediaAdmission.Scopes[0].Uncertainty, converted.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters} {
		message.ProtoReflect().SetUnknown(nil)
	}
	require.Equal(t, "clock", cloned.MediaAdmission.ClockCounters.CounterEpoch)
	require.Equal(t, "signaling", cloned.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch)
	require.EqualValues(t, 99, cloned.MediaAdmission.ClockCounters.Version)
	require.EqualValues(t, 99, cloned.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters.Version)
	require.True(t, cloned.MediaAdmission.ClockCounters.CountersSaturated)
	require.False(t, cloned.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters.CountersSaturated)
	for _, message := range []proto.Message{cloned.MediaAdmission, cloned.MediaAdmission.ClockCounters, cloned.MediaAdmission.Scopes[0], cloned.MediaAdmission.Scopes[0].Uncertainty, cloned.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters} {
		require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
	}
	require.Equal(t, "capture", cloned.CounterEpoch)
	require.False(t, *cloned.CountersSaturated)
	require.False(t, *cloned.SourceStatsReported)
	require.EqualValues(t, 11, cloned.MediaAdmission.Scopes[0].ConfirmedGeneration)
	require.EqualValues(t, 17, cloned.MediaAdmission.Scopes[0].Uncertainty.UnknownCalls)
	require.EqualValues(t, 43, cloned.MediaAdmission.Scopes[0].Uncertainty.ReplayGuards)
	hunter.Stats.RtpEbpf = &management.MediaAdmissionStatus{Enabled: true, Scopes: []*management.MediaAdmissionScope{{Uncertainty: &management.MediaAdmissionUncertainty{}}}}
	cleared := (&Client{}).convertToHunterInfo(hunter)
	require.Nil(t, cleared.MediaAdmission.ClockCounters)
	require.Nil(t, cleared.MediaAdmission.Scopes[0].Uncertainty.DiagnosticCounters)
	hunter.Stats.RtpEbpf = nil
	require.Nil(t, (&Client{}).convertToHunterInfo(hunter).MediaAdmission)
}
