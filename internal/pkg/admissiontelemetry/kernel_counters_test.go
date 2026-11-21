package admissiontelemetry

import (
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
	"math"
	"testing"
)

func TestKernelCounterProjectionIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "zero", "maximum", "overflow", "read failed"} {
		t.Run(state, func(t *testing.T) {
			count := uint64(0)
			if state == "maximum" || state == "overflow" {
				count = math.MaxUint64
			}
			epoch := "backend"
			if state == "absent" {
				epoch = ""
			}
			s := mediaadmission.Snapshot{Evidence: mediaadmission.EvidenceStats{KernelCounterEpoch: epoch, KernelCountersSaturated: state == "overflow", KernelLost: count, CounterEpoch: "reader", ClockCounterEpoch: "clock"}, Scopes: []mediaadmission.ScopeTelemetry{
				{ScopeStatus: mediaadmission.ScopeStatus{Domain: 1, CounterEpoch: "controller", Owners: 3, DesiredGeneration: 7}, DecisionCounterEpoch: epoch, DecisionCountersSaturated: state == "overflow", CounterReadFailed: state == "read failed"},
				{ScopeStatus: mediaadmission.ScopeStatus{Domain: 2}, DecisionCounterEpoch: "other-backend"},
			}}
			s.Scopes[0].Counters[0] = count
			s.Scopes[0].Counters[11] = count
			s.Scopes[1].Counters[0] = 9
			if state == "read failed" {
				s.Evidence.KernelCounterEpoch = ""
			}
			out := ToProto(s)
			if epoch == "" || state == "read failed" {
				require.Nil(t, out.Scopes[0].KernelCounters)
				require.Nil(t, out.KernelLossCounters)
			} else {
				require.EqualValues(t, 1, out.Scopes[0].KernelCounters.Version)
				require.Equal(t, epoch, out.Scopes[0].KernelCounters.CounterEpoch)
				require.Equal(t, state == "overflow", out.Scopes[0].KernelCounters.CountersSaturated)
				require.Equal(t, epoch, out.KernelLossCounters.CounterEpoch)
				require.Equal(t, state == "overflow", out.KernelLossCounters.CountersSaturated)
			}
			require.Equal(t, count, out.Scopes[0].DecisionCounters[0])
			require.Equal(t, count, out.EvidenceKernelLost)
			require.EqualValues(t, 9, out.Scopes[1].DecisionCounters[0])
			require.False(t, out.Scopes[1].KernelCounters.CountersSaturated)
			require.Equal(t, "reader", out.EvidenceCounters.CounterEpoch)
			require.False(t, out.EvidenceCounters.CountersSaturated)
			require.Equal(t, "clock", out.ClockCounters.CounterEpoch)
			require.False(t, out.ClockCounters.CountersSaturated)
			require.Equal(t, "controller", out.Scopes[0].ControllerCounters.CounterEpoch)
			require.False(t, out.Scopes[0].ControllerCounters.CountersSaturated)
			require.EqualValues(t, 3, out.Scopes[0].Owners)
			require.EqualValues(t, 7, out.Scopes[0].DesiredGeneration)
			out.Scopes[0].DecisionCounters[0] = 17
			require.Equal(t, count, s.Scopes[0].Counters[0])
			out.Scopes[1].KernelCounters.CounterEpoch = "mutated"
			require.Equal(t, "other-backend", ToProto(s).Scopes[1].KernelCounters.CounterEpoch)
		})
	}
}
