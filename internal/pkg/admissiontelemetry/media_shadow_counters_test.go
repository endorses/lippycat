package admissiontelemetry

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestMediaShadowCounterMappingIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "zero", "maximum", "media overflow", "shadow overflow"} {
		t.Run(state, func(t *testing.T) {
			value := uint64(0)
			if state == "maximum" || state == "media overflow" || state == "shadow overflow" {
				value = math.MaxUint64
			}
			m := mediaadmission.MediaDiagnostics{CounterEpoch: "media", CountersSaturated: state == "media overflow", AttributedPackets: value, TrackingRejected: value, Alerts: value, AttributionDropped: value, Tracked: 2, SelectedAnsweredWithoutMedia: 1, UnknownExpectation: 3, InactiveSelected: 4, ObservationUncertain: 5}
			h := mediaadmission.ShadowStats{CounterEpoch: "shadow", CountersSaturated: state == "shadow overflow", Preselection: value, PublicationWindow: value, RejectedAfterPublication: value, Admitted: value, Incomplete: value, Ambiguous: value, TooLarge: value, Late: value, TrackingRejected: value, Pending: 6, Owners: 7}
			if state == "absent" {
				m.CounterEpoch, h.CounterEpoch = "", ""
				m.CountersSaturated, h.CountersSaturated = true, true
			}
			s := mediaadmission.Snapshot{Media: m, Shadow: h, Metadata: mediaadmission.MetadataStats{CounterEpoch: "metadata"}, Evidence: mediaadmission.EvidenceStats{CounterEpoch: "reader", KernelLost: 11, ClockReadErrors: 13, SampleEvery: 17}, Scopes: []mediaadmission.ScopeTelemetry{{ScopeStatus: mediaadmission.ScopeStatus{CounterEpoch: "controller", DesiredGeneration: 19}}}}
			p := ToProto(s)
			if state == "absent" {
				require.Nil(t, p.MediaDiagnosticCounters)
				require.Nil(t, p.ShadowCounters)
			} else {
				require.EqualValues(t, 1, p.MediaDiagnosticCounters.Version)
				require.EqualValues(t, 1, p.ShadowCounters.Version)
				require.Equal(t, "media", p.MediaDiagnosticCounters.CounterEpoch)
				require.Equal(t, "shadow", p.ShadowCounters.CounterEpoch)
				require.Equal(t, state == "media overflow", p.MediaDiagnosticCounters.CountersSaturated)
				require.Equal(t, state == "shadow overflow", p.ShadowCounters.CountersSaturated)
				p.MediaDiagnosticCounters.CounterEpoch = "changed"
				p.ShadowCounters.CounterEpoch = "changed"
				require.Equal(t, "media", ToProto(s).MediaDiagnosticCounters.CounterEpoch)
				require.Equal(t, "shadow", ToProto(s).ShadowCounters.CounterEpoch)
			}
			for _, got := range []uint64{p.AttributedMediaPackets, p.DiagnosticTrackingRejected, p.MissingMediaAlerts, p.DiagnosticAttributionDropped, p.SampledPreSelection, p.SampledPublicationWindow, p.SampledRejectedAfterPublication, p.SampledAdmitted, p.SampledIncomplete, p.SampledAmbiguous, p.SampledIdentityUnavailable, p.SampledLate, p.CorrelationTrackingRejected} {
				require.Equal(t, value, got)
			}
			require.EqualValues(t, 2, p.DiagnosticCalls)
			require.EqualValues(t, 1, p.SelectedAnsweredWithoutMedia)
			require.EqualValues(t, 3, p.MediaExpectationUnknown)
			require.EqualValues(t, 4, p.MediaExpectationInactive)
			require.EqualValues(t, 5, p.DiagnosticObservationUncertain)
			require.EqualValues(t, 6, p.CorrelationPending)
			require.EqualValues(t, 11, p.EvidenceKernelLost)
			require.EqualValues(t, 13, p.EvidenceClockReadErrors)
			require.EqualValues(t, 17, p.ShadowSampleEvery)
			require.EqualValues(t, 19, p.Scopes[0].DesiredGeneration)
			require.False(t, p.MetadataCounters.CountersSaturated)
			require.False(t, p.EvidenceCounters.CountersSaturated)
			require.False(t, p.Scopes[0].ControllerCounters.CountersSaturated)
			require.False(t, p.EvidenceIncomplete)
		})
	}
}
