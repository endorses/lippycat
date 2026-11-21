package admissiontelemetry

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestControllerEvidenceCounterProjectionIndependentOwners(t *testing.T) {
	for _, owner := range []string{"controller", "evidence"} {
		for _, state := range []string{"absent", "zero", "maximum", "overflow"} {
			t.Run(owner+"/"+state, func(t *testing.T) {
				count := uint64(0)
				if state == "maximum" || state == "overflow" {
					count = math.MaxUint64
				}
				controller := mediaadmission.ScopeStatus{CounterEpoch: "scope", Domain: 1, Owners: 2, DesiredGeneration: 31, InstalledGeneration: 30, PendingUpdates: 1}
				evidence := mediaadmission.EvidenceStats{CounterEpoch: "reader", Retained: 3, Capacity: 4, SampleEvery: 7, KernelLost: 11, ClockReadErrors: 13}
				if owner == "controller" {
					controller.UpdateErrors, controller.ControlErrors, controller.Recoveries, controller.StaleUpdates = count, count, count, count
					controller.CountersSaturated = state == "overflow"
					if state == "absent" {
						controller.CounterEpoch = ""
						controller.CountersSaturated = true // another owner must not qualify a literal
					}
				} else {
					evidence.Received, evidence.Overwritten, evidence.Malformed, evidence.ReadErrors = count, count, count, count
					evidence.CountersSaturated = state == "overflow"
					if state == "absent" {
						evidence.CounterEpoch = ""
						evidence.CountersSaturated = true
					}
				}
				s := mediaadmission.Snapshot{Scopes: []mediaadmission.ScopeTelemetry{{ScopeStatus: controller}}, Evidence: evidence, Metadata: mediaadmission.MetadataStats{CounterEpoch: "metadata"}, Shadow: mediaadmission.ShadowStats{Incomplete: 17}, Media: mediaadmission.MediaDiagnostics{Alerts: 19}}
				p := ToProto(s)
				scope := p.Scopes[0]
				if controller.CounterEpoch == "" {
					require.Nil(t, scope.ControllerCounters)
				} else {
					require.EqualValues(t, 1, scope.ControllerCounters.Version)
					require.Equal(t, "scope", scope.ControllerCounters.CounterEpoch)
					require.Equal(t, controller.CountersSaturated, scope.ControllerCounters.CountersSaturated)
				}
				if evidence.CounterEpoch == "" {
					require.Nil(t, p.EvidenceCounters)
				} else {
					require.EqualValues(t, 1, p.EvidenceCounters.Version)
					require.Equal(t, "reader", p.EvidenceCounters.CounterEpoch)
					require.Equal(t, evidence.CountersSaturated, p.EvidenceCounters.CountersSaturated)
				}
				require.Equal(t, []uint64{controller.UpdateErrors, controller.ControlErrors, controller.Recoveries, controller.StaleUpdates}, []uint64{scope.UpdateErrors, scope.ControlErrors, scope.Recoveries, scope.StaleUpdates})
				require.Equal(t, []uint64{evidence.Received, evidence.Overwritten, evidence.Malformed, evidence.ReadErrors}, []uint64{p.EvidenceReceived, p.EvidenceOverwritten, p.EvidenceMalformed, p.EvidenceReadErrors})
				require.False(t, p.MetadataCounters.CountersSaturated)
				require.EqualValues(t, 2, scope.Owners)
				require.EqualValues(t, 31, scope.DesiredGeneration)
				require.EqualValues(t, 30, scope.InstalledGeneration)
				require.EqualValues(t, 1, scope.PendingUpdates)
				require.EqualValues(t, 3, p.EvidenceRetained)
				require.EqualValues(t, 4, p.EvidenceCapacity)
				require.EqualValues(t, 7, p.ShadowSampleEvery)
				require.EqualValues(t, 11, p.EvidenceKernelLost)
				require.EqualValues(t, 13, p.EvidenceClockReadErrors)
				require.EqualValues(t, 17, p.SampledIncomplete)
				require.EqualValues(t, 19, p.MissingMediaAlerts)
				require.False(t, p.EvidenceIncomplete)
				if scope.ControllerCounters != nil {
					scope.ControllerCounters.CounterEpoch = "mutated"
					require.Equal(t, "scope", ToProto(s).Scopes[0].ControllerCounters.CounterEpoch)
				}
				if p.EvidenceCounters != nil {
					p.EvidenceCounters.CounterEpoch = "mutated"
					require.Equal(t, "reader", ToProto(s).EvidenceCounters.CounterEpoch)
				}
			})
		}
	}
}
