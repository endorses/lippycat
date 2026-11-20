package fragmenttelemetry

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestFragmentWireRetainsUnitsReasonsAndDetachedValues(t *testing.T) {
	reasons := capture.FragmentRejectionCounts{Malformed: 1, OverlapConflict: 2, HeaderConflict: 3, TerminalConflict: 4, Invalidated: 5, DatagramLimit: 6, FragmentLimit: 7, PayloadLimit: 8, DatagramFragmentLimit: 9, Saturated: true}
	want := capture.OfflineFragmentDiagnostics{
		IPv4: capture.IPv4DefragSnapshot{ObservedFragments: math.MaxUint64, CompletedDatagrams: 7, RejectedFragments: math.MaxUint64, ExpiredDatagrams: 9, CapacityEvictions: 0, InFlightDatagrams: 2, InFlightFragments: 3, InFlightPayloadBytes: 24, Rejections: reasons},
		IPv6: capture.IPv6DefragSnapshot{ObservedFragments: 15, CompletedDatagrams: 2, AtomicDatagrams: 3, RejectedFragments: math.MaxUint64, ExpiredDatagrams: 4, RetainedDatagrams: 3, InFlightFragments: 1, InFlightPayloadBytes: 8, PoisonedDatagrams: 2, Rejections: reasons},
	}
	wire := ToProto("physical-activation", ModeLive, want)
	require.NotNil(t, wire)
	encoded, err := proto.Marshal(wire)
	require.NoError(t, err)
	var received management.FragmentTelemetry
	require.NoError(t, proto.Unmarshal(encoded, &received))
	got, known := FromProto(&received)
	require.True(t, known)
	require.Equal(t, want, got)
	require.Equal(t, "physical-activation", received.CaptureEpoch)
	require.True(t, received.Ipv4.RejectionReasons.Saturated, "only rejection totals/reasons carry this qualifier")
	got.IPv4.Rejections.Malformed = 999
	require.EqualValues(t, 1, received.Ipv4.RejectionReasons.Malformed)
	wire.Ipv6.RejectionReasons.Invalidated = 888
	require.EqualValues(t, 5, want.IPv6.Rejections.Invalidated)
}

func TestFragmentMeasurementAvailabilityIsQualifiedSeparatelyFromZero(t *testing.T) {
	zero := ToProto("activation", ModeOfflineFinal, capture.OfflineFragmentDiagnostics{})
	require.NotNil(t, zero)
	got, known := FromProto(zero)
	require.True(t, known)
	require.Zero(t, got)
	for name, change := range map[string]func(*management.FragmentTelemetry){
		"empty_epoch":     func(v *management.FragmentTelemetry) { v.CaptureEpoch = "" },
		"unknown_version": func(v *management.FragmentTelemetry) { v.Version++ },
		"absent_version":  func(v *management.FragmentTelemetry) { v.Version = 0 },
		"unknown_mode":    func(v *management.FragmentTelemetry) { v.Mode = "future" },
		"no_ipv4":         func(v *management.FragmentTelemetry) { v.Ipv4 = nil },
		"no_ipv6":         func(v *management.FragmentTelemetry) { v.Ipv6 = nil },
		"no_v4_reasons":   func(v *management.FragmentTelemetry) { v.Ipv4.RejectionReasons = nil },
		"no_v6_reasons":   func(v *management.FragmentTelemetry) { v.Ipv6.RejectionReasons = nil },
		"overflow_gauge":  func(v *management.FragmentTelemetry) { v.Ipv6.InFlightPayloadBytes = math.MaxUint64 },
		"retained_final":  func(v *management.FragmentTelemetry) { v.Ipv4.InFlightDatagrams = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			value := proto.Clone(zero).(*management.FragmentTelemetry)
			change(value)
			before := proto.Clone(value)
			got, known := FromProto(value)
			require.False(t, known)
			require.Zero(t, got)
			require.True(t, proto.Equal(before, value), "qualification must not rewrite unknown status")
		})
	}
	require.False(t, Valid(nil))
	require.Nil(t, ToProto("", ModeLive, capture.OfflineFragmentDiagnostics{}))
	require.Nil(t, ToProto("activation", ModeLive, capture.OfflineFragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{InFlightPayloadBytes: -1}}))
}

func TestOfflineFinalCountersSurviveRetirementWithoutReclassifyingExpiry(t *testing.T) {
	want := capture.OfflineFragmentDiagnostics{IPv4: capture.IPv4DefragSnapshot{ObservedFragments: 4, CompletedDatagrams: 1, ExpiredDatagrams: 1}, IPv6: capture.IPv6DefragSnapshot{ObservedFragments: 5, AtomicDatagrams: 1}}
	value := ToProto("pass-epoch", ModeOfflineFinal, want)
	require.NotNil(t, value)
	got, known := FromProto(value)
	require.True(t, known)
	require.Equal(t, want, got)
	want.IPv6.PoisonedDatagrams = 1
	require.Nil(t, ToProto("pass-epoch", ModeOfflineFinal, want), "a final summary cannot claim retired state is still retained")
}
