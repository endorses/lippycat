package statusclient

import (
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"math"
	"testing"
)

func TestAdmissionKernelCountersJSONAndDetachedFutureMessages(t *testing.T) {
	for _, metadata := range []*management.DiagnosticCounterMetadata{nil, {}, {Version: 1}, {Version: 99, CounterEpoch: "future"}, {Version: 1, CounterEpoch: "backend"}, {Version: 1, CounterEpoch: "backend", CountersSaturated: true}} {
		status := &management.MediaAdmissionStatus{KernelLossCounters: metadata, EvidenceKernelLost: math.MaxUint64, EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "reader"}, Scopes: []*management.MediaAdmissionScope{{Domain: 1, KernelCounters: metadata, DecisionCounters: []uint64{0, math.MaxUint64}}, {Domain: 2, KernelCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other"}, DecisionCounters: []uint64{7}}}}
		unknown := []byte{0xa0, 0x06, 7}
		status.ProtoReflect().SetUnknown(unknown)
		if metadata != nil {
			metadata.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
		}
		hunter := &management.ConnectedHunter{Stats: &management.HunterStats{RtpEbpf: status}}
		detached := hunterToJSON(hunter).Stats.RTPEBPF
		topology := processorNodeToJSON(&management.ProcessorNode{Hunters: []*management.ConnectedHunter{hunter}}).Hunters[0].Stats.RTPEBPF
		for _, pretty := range []bool{false, true} {
			body, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{RtpEbpf: status}}, pretty)
			require.NoError(t, err)
			var got struct {
				Admission *management.MediaAdmissionStatus `json:"rtp_ebpf"`
			}
			require.NoError(t, json.Unmarshal(body, &got))
			require.NotNil(t, got.Admission)
			if metadata == nil {
				require.Nil(t, got.Admission.KernelLossCounters)
			} else {
				require.Equal(t, metadata.Version, got.Admission.KernelLossCounters.Version)
				require.Equal(t, metadata.CounterEpoch, got.Admission.KernelLossCounters.CounterEpoch)
				require.Equal(t, metadata.CountersSaturated, got.Admission.KernelLossCounters.CountersSaturated)
			}
			require.Equal(t, processorcount.ValidMetadata(metadata), processorcount.ValidMetadata(got.Admission.Scopes[0].KernelCounters))
			require.Equal(t, uint64(math.MaxUint64), got.Admission.EvidenceKernelLost)
			require.EqualValues(t, 7, got.Admission.Scopes[1].DecisionCounters[0])
		}
		if metadata != nil {
			metadata.CounterEpoch = "mutated"
			metadata.ProtoReflect().SetUnknown(nil)
			require.NotEqual(t, metadata.CounterEpoch, detached.KernelLossCounters.CounterEpoch)
			require.Equal(t, unknown, []byte(detached.KernelLossCounters.ProtoReflect().GetUnknown()))
		}
		status.Scopes[0].DecisionCounters[0] = 17
		status.ProtoReflect().SetUnknown(nil)
		for _, copy := range []*management.MediaAdmissionStatus{detached, topology} {
			require.Zero(t, copy.Scopes[0].DecisionCounters[0])
			require.Equal(t, unknown, []byte(copy.ProtoReflect().GetUnknown()))
			require.Equal(t, "reader", copy.EvidenceCounters.CounterEpoch)
		}
	}
	require.Nil(t, hunterToJSON(&management.ConnectedHunter{}).Stats)
}
