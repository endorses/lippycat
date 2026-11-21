package admissiontelemetry

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestSignalingClockCounterMappingIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "zero", "maximum", "signaling overflow", "clock overflow"} {
		t.Run(state, func(t *testing.T) {
			value := uint64(0)
			if state == "maximum" || state == "signaling overflow" || state == "clock overflow" {
				value = math.MaxUint64
			}
			u := mediaadmission.UncertaintyStats{CounterEpoch: "signaling", CountersSaturated: state == "signaling overflow", IdenticalDuplicates: value, ConflictingDuplicates: value, MalformedRSeq: value, MalformedRAck: value, ReplayUnrecorded: value, UnknownCalls: 2, ReplayGuards: 3, ReplayGuardCapacity: 5, ReplayGuardBytes: 384, ReplayGuardByteLimit: 640, ReplayWindowNanos: 7, ReplayDegradedNanos: 11}
			u.Reasons[mediaadmission.ReasonEvidenceLoss] = 13
			e := mediaadmission.EvidenceStats{CounterEpoch: "reader", ClockCounterEpoch: "clock", ClockCountersSaturated: state == "clock overflow", ClockReadErrors: value, Received: 17, KernelLost: 19}
			if state == "absent" {
				u.CounterEpoch, e.ClockCounterEpoch = "", ""
				u.CountersSaturated, e.ClockCountersSaturated = true, true
			}
			s := mediaadmission.Snapshot{Evidence: e, Media: mediaadmission.MediaDiagnostics{CounterEpoch: "media"}, Shadow: mediaadmission.ShadowStats{CounterEpoch: "shadow"}, Metadata: mediaadmission.MetadataStats{CounterEpoch: "metadata"}, Scopes: []mediaadmission.ScopeTelemetry{{ScopeStatus: mediaadmission.ScopeStatus{CounterEpoch: "controller", DesiredGeneration: 23, Uncertainty: u}}}}
			p := ToProto(s)
			got := p.Scopes[0].Uncertainty
			if state == "absent" {
				require.Nil(t, p.ClockCounters)
				require.Nil(t, got.DiagnosticCounters)
			} else {
				require.EqualValues(t, 1, p.ClockCounters.Version)
				require.EqualValues(t, 1, got.DiagnosticCounters.Version)
				require.Equal(t, "clock", p.ClockCounters.CounterEpoch)
				require.Equal(t, "signaling", got.DiagnosticCounters.CounterEpoch)
				require.Equal(t, state == "clock overflow", p.ClockCounters.CountersSaturated)
				require.Equal(t, state == "signaling overflow", got.DiagnosticCounters.CountersSaturated)
				p.ClockCounters.CounterEpoch = "changed"
				got.DiagnosticCounters.CounterEpoch = "changed"
				require.Equal(t, "clock", ToProto(s).ClockCounters.CounterEpoch)
				require.Equal(t, "signaling", ToProto(s).Scopes[0].Uncertainty.DiagnosticCounters.CounterEpoch)
			}
			for _, count := range []uint64{p.EvidenceClockReadErrors, got.IdenticalDuplicates, got.ConflictingDuplicates, got.MalformedRseq, got.MalformedRack, got.ReplayUnrecorded} {
				require.Equal(t, value, count)
			}
			require.EqualValues(t, 2, got.UnknownCalls)
			require.EqualValues(t, 3, got.ReplayGuards)
			require.EqualValues(t, 5, got.ReplayGuardCapacity)
			require.EqualValues(t, 384, got.ReplayGuardBytes)
			require.EqualValues(t, 640, got.ReplayGuardByteLimit)
			require.EqualValues(t, 7, got.ReplayWindowNs)
			require.EqualValues(t, 11, got.ReplayDegradedNs)
			require.EqualValues(t, 13, got.EvidenceLoss)
			require.EqualValues(t, 17, p.EvidenceReceived)
			require.EqualValues(t, 19, p.EvidenceKernelLost)
			require.EqualValues(t, 23, p.Scopes[0].DesiredGeneration)
			for _, other := range []bool{p.EvidenceCounters.CountersSaturated, p.MetadataCounters.CountersSaturated, p.MediaDiagnosticCounters.CountersSaturated, p.ShadowCounters.CountersSaturated, p.Scopes[0].ControllerCounters.CountersSaturated} {
				require.False(t, other)
			}
			require.False(t, p.EvidenceIncomplete, "mapping cannot derive completeness from a diagnostic total")
		})
	}
}
