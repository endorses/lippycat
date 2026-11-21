package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestAdmissionControllerEvidenceRemoteTopologySnapshotsDetachAndClear(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 23)
	admission := &management.MediaAdmissionStatus{EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "evidence", CountersSaturated: true}, EvidenceReceived: 7, EvidenceRetained: 3, EvidenceKernelLost: 11, Scopes: []*management.MediaAdmissionScope{{Domain: 7, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}, Recoveries: 13, ConfirmedGeneration: 17}, {Domain: 8, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-controller", CountersSaturated: true}}}}
	for _, message := range []proto.Message{admission, admission.EvidenceCounters, admission.Scopes[0], admission.Scopes[0].ControllerCounters} {
		message.ProtoReflect().SetUnknown(unknown)
	}
	original := &management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}}}}}}
	wire, err := proto.Marshal(original)
	require.NoError(t, err)
	var received management.TopologyResponse
	require.NoError(t, proto.Unmarshal(wire, &received))
	remoteHunter := received.Processor.DownstreamProcessors[0].Hunters[0]
	converted := (&Client{}).convertToHunterInfo(remoteHunter)
	cloned := types.CloneHunterTelemetrySnapshots([]types.HunterInfo{converted})[0]
	remoteHunter.Stats.RtpEbpf.EvidenceCounters.CounterEpoch = "mutated"
	remoteHunter.Stats.RtpEbpf.Scopes[0].ControllerCounters.CounterEpoch = "mutated"
	converted.MediaAdmission.EvidenceCounters.CounterEpoch = "local mutation"
	converted.MediaAdmission.Scopes[0].ControllerCounters.CounterEpoch = "local mutation"
	for _, message := range []proto.Message{converted.MediaAdmission, converted.MediaAdmission.EvidenceCounters, converted.MediaAdmission.Scopes[0], converted.MediaAdmission.Scopes[0].ControllerCounters} {
		message.ProtoReflect().SetUnknown(nil)
	}
	require.Equal(t, "evidence", cloned.MediaAdmission.EvidenceCounters.CounterEpoch)
	require.EqualValues(t, 99, cloned.MediaAdmission.EvidenceCounters.Version)
	require.True(t, cloned.MediaAdmission.EvidenceCounters.CountersSaturated)
	require.Equal(t, "controller", cloned.MediaAdmission.Scopes[0].ControllerCounters.CounterEpoch)
	require.False(t, cloned.MediaAdmission.Scopes[0].ControllerCounters.CountersSaturated)
	require.True(t, cloned.MediaAdmission.Scopes[1].ControllerCounters.CountersSaturated)
	for _, message := range []proto.Message{cloned.MediaAdmission, cloned.MediaAdmission.EvidenceCounters, cloned.MediaAdmission.Scopes[0], cloned.MediaAdmission.Scopes[0].ControllerCounters} {
		require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
	}
	require.False(t, *cloned.SourceStatsReported)
	require.False(t, *cloned.CountersSaturated)
	require.Equal(t, "capture", cloned.CounterEpoch)
	require.EqualValues(t, 3, cloned.MediaAdmission.EvidenceRetained)
	require.EqualValues(t, 11, cloned.MediaAdmission.EvidenceKernelLost)
	require.EqualValues(t, 17, cloned.MediaAdmission.Scopes[0].ConfirmedGeneration)
	remoteHunter.Stats.RtpEbpf = &management.MediaAdmissionStatus{Enabled: true}
	cleared := (&Client{}).convertToHunterInfo(remoteHunter)
	require.Nil(t, cleared.MediaAdmission.EvidenceCounters)
	require.Empty(t, cleared.MediaAdmission.Scopes)
	remoteHunter.Stats.RtpEbpf = nil
	require.Nil(t, (&Client{}).convertToHunterInfo(remoteHunter).MediaAdmission)
}
