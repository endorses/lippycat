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

func TestAdmissionControllerEvidenceJSONPreservesIndependentOwnerAvailability(t *testing.T) {
	for _, state := range []string{"absent", "empty epoch", "future", "zero", "exact maximum", "evidence overflow", "controller overflow"} {
		t.Run(state, func(t *testing.T) {
			metadata := func(epoch string) *management.DiagnosticCounterMetadata {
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
			if state == "exact maximum" || strings.HasSuffix(state, " overflow") {
				value = math.MaxUint64
			}
			admission := &management.MediaAdmissionStatus{EvidenceCounters: metadata("evidence"), EvidenceReceived: value, EvidenceOverwritten: value, EvidenceMalformed: value, EvidenceReadErrors: value, EvidenceRetained: 3, EvidenceCapacity: 8, EvidenceIncomplete: true, EvidenceKernelLost: 11, EvidenceClockReadErrors: 13, MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}, Scopes: []*management.MediaAdmissionScope{{Domain: 7, ControllerCounters: metadata("controller"), UpdateErrors: value, ControlErrors: value, Recoveries: value, StaleUpdates: value, ConfirmedGeneration: 17, Owners: 5, DecisionCounters: []uint64{19}}, {Domain: 8, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-controller"}}}}
			hunter := &management.ConnectedHunter{SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), RtpEbpf: admission}}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: admission}, Hunters: []*management.ConnectedHunter{hunter}}
			encoded, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var result StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &result))
			require.True(t, proto.Equal(admission, result.RTPEBPF))
			encoded, err = HuntersToJSON(response.Hunters, false)
			require.NoError(t, err)
			var hunters []HunterJSON
			require.NoError(t, json.Unmarshal(encoded, &hunters))
			require.True(t, proto.Equal(admission, hunters[0].Stats.RTPEBPF))
			require.False(t, *hunters[0].SourceStatsReported)
			require.False(t, *hunters[0].Stats.CountersSaturated)
			require.Equal(t, "capture", hunters[0].Stats.CounterEpoch)
			encoded, err = TopologyToJSON(&management.TopologyResponse{Processor: &management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: response.Hunters}}}}, false)
			require.NoError(t, err)
			var topology TopologyNodeJSON
			require.NoError(t, json.Unmarshal(encoded, &topology))
			require.True(t, proto.Equal(admission, topology.DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF))
			valid := state != "absent" && state != "empty epoch" && state != "future"
			require.Equal(t, valid, processorcount.ValidMetadata(result.RTPEBPF.EvidenceCounters))
			require.Equal(t, valid, processorcount.ValidMetadata(result.RTPEBPF.Scopes[0].ControllerCounters))
			require.Equal(t, state == "evidence overflow", result.RTPEBPF.EvidenceCounters.GetCountersSaturated())
			require.Equal(t, state == "controller overflow", result.RTPEBPF.Scopes[0].ControllerCounters.GetCountersSaturated())
			require.False(t, result.RTPEBPF.MetadataCounters.CountersSaturated)
			require.False(t, result.RTPEBPF.Scopes[1].ControllerCounters.CountersSaturated)
			response.ProcessorStats.RtpEbpf = nil
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "rtp_ebpf")
			hunter.Stats.RtpEbpf = nil
			encoded, err = HuntersToJSON(response.Hunters, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "rtp_ebpf")
		})
	}
}

func TestAdmissionControllerEvidenceJSONSnapshotsDetachFutureAndUnknownMetadata(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 19000, protowire.VarintType), 23)
	value := &management.MediaAdmissionStatus{EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "evidence"}, Scopes: []*management.MediaAdmissionScope{{ControllerCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "controller"}}}}
	for _, message := range []proto.Message{value, value.EvidenceCounters, value.Scopes[0], value.Scopes[0].ControllerCounters} {
		message.ProtoReflect().SetUnknown(unknown)
	}
	hunter := &management.ConnectedHunter{Stats: &management.HunterStats{RtpEbpf: value}}
	direct := hunterToJSON(hunter).Stats.RTPEBPF
	topology := processorNodeToJSON(&management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}).DownstreamProcessors[0].Hunters[0].Stats.RTPEBPF
	value.EvidenceCounters.CounterEpoch = "mutated"
	value.Scopes[0].ControllerCounters.CounterEpoch = "mutated"
	for _, message := range []proto.Message{value, value.EvidenceCounters, value.Scopes[0], value.Scopes[0].ControllerCounters} {
		message.ProtoReflect().SetUnknown(nil)
	}
	for _, snapshot := range []*management.MediaAdmissionStatus{direct, topology} {
		require.Equal(t, "evidence", snapshot.EvidenceCounters.CounterEpoch)
		require.Equal(t, "controller", snapshot.Scopes[0].ControllerCounters.CounterEpoch)
		for _, message := range []proto.Message{snapshot, snapshot.EvidenceCounters, snapshot.Scopes[0], snapshot.Scopes[0].ControllerCounters} {
			require.Equal(t, unknown, []byte(message.ProtoReflect().GetUnknown()))
		}
	}
}
