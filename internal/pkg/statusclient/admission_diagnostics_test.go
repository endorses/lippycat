package statusclient

import (
	"encoding/json"
	"fmt"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"math"
	"testing"
)

func TestAdmissionDiagnosticsJSONOwnsOptionalFutureSnapshots(t *testing.T) {
	for _, version := range []uint32{0, 1, 99} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			rules := &management.DiagnosticCounterMetadata{Version: version, CounterEpoch: "rules", CountersSaturated: true}
			metadata := &management.DiagnosticCounterMetadata{Version: version, CounterEpoch: "metadata"}
			stats := &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), MediaRules: &management.MediaRuleStatus{DiagnosticCounters: rules, CandidateOverflows: math.MaxUint64}, LearnedRules: &management.LearnedRuleStatus{DiagnosticCounters: rules, CapacityRejections: math.MaxUint64}, RtpEbpf: &management.MediaAdmissionStatus{MetadataCounters: metadata, MetadataSelectedRejected: math.MaxUint64, PendingDialogs: 3}}
			unknown := protowire.AppendTag(nil, 19000, protowire.VarintType)
			unknown = protowire.AppendVarint(unknown, 17)
			stats.RtpEbpf.ProtoReflect().SetUnknown(unknown)
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{MediaRules: stats.MediaRules, LearnedRules: stats.LearnedRules, RtpEbpf: stats.RtpEbpf}, Hunters: []*management.ConnectedHunter{{HunterId: "edge", Stats: stats}}}
			encoded, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var got StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &got))
			cloned := types.CloneMediaAdmissionStatus(stats.RtpEbpf)
			hunter := hunterToJSON(response.Hunters[0])
			topology := processorNodeToJSON(&management.ProcessorNode{DownstreamProcessors: []*management.ProcessorNode{{Hunters: response.Hunters}}})
			require.Equal(t, "rules", topology.DownstreamProcessors[0].Hunters[0].Stats.LearnedRules.DiagnosticCounters.CounterEpoch)
			rules.CounterEpoch = "mutated"
			metadata.CounterEpoch = "mutated"
			stats.RtpEbpf.ProtoReflect().SetUnknown(nil)
			for _, m := range []*management.DiagnosticCounterMetadata{got.MediaRules.DiagnosticCounters, got.LearnedRules.DiagnosticCounters, hunter.Stats.MediaRules.DiagnosticCounters, hunter.Stats.LearnedRules.DiagnosticCounters} {
				require.Equal(t, "rules", m.CounterEpoch)
				require.Equal(t, version == 1, processorcount.ValidMetadata(m))
				require.True(t, m.CountersSaturated)
			}
			require.Equal(t, "metadata", got.RTPEBPF.MetadataCounters.CounterEpoch)
			require.False(t, got.RTPEBPF.MetadataCounters.CountersSaturated)
			require.Equal(t, unknown, []byte(cloned.ProtoReflect().GetUnknown()))
			require.EqualValues(t, 3, got.RTPEBPF.PendingDialogs)
			require.EqualValues(t, uint64(math.MaxUint64), got.LearnedRules.CapacityRejections)
			require.Equal(t, "capture", hunter.Stats.CounterEpoch)
			require.False(t, *hunter.Stats.CountersSaturated)
			response.ProcessorStats = &management.ProcessorStats{}
			response.Hunters[0].Stats = &management.HunterStats{}
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var cleared StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &cleared))
			require.Nil(t, cleared.MediaRules)
			require.Nil(t, cleared.LearnedRules)
			require.Nil(t, cleared.RTPEBPF)
			require.Nil(t, hunterToJSON(response.Hunters[0]).Stats.RTPEBPF)
		})
	}
}
