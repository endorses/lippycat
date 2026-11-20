// Package fragmenttelemetry maps observational fragment-owner snapshots to
// management status. It never samples clocks or changes reassembly ownership.
package fragmenttelemetry

import (
	"math"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
)

const (
	Version          uint32 = 1
	ModeLive                = "live"
	ModeOfflineFinal        = "offline_final"
)

// ToProto publishes a detached, qualified snapshot. Epoch is the actual capture
// activation, independent of the cumulative source-statistics owner. Live values
// are last sampled owner state; offline final values have retired zero gauges.
// Invalid local values remain unavailable rather than wrapping signed gauges.
func ToProto(epoch, mode string, d capture.OfflineFragmentDiagnostics) *management.FragmentTelemetry {
	if epoch == "" || (mode != ModeLive && mode != ModeOfflineFinal) ||
		d.IPv4.InFlightDatagrams < 0 || d.IPv4.InFlightFragments < 0 || d.IPv4.InFlightPayloadBytes < 0 ||
		d.IPv6.RetainedDatagrams < 0 || d.IPv6.InFlightFragments < 0 || d.IPv6.InFlightPayloadBytes < 0 || d.IPv6.PoisonedDatagrams < 0 {
		return nil
	}
	result := &management.FragmentTelemetry{
		Version: Version, CaptureEpoch: epoch, Mode: mode,
		Ipv4: &management.IPv4FragmentTelemetry{
			ObservedFragments: d.IPv4.ObservedFragments, CompletedDatagrams: d.IPv4.CompletedDatagrams,
			RejectedFragments: d.IPv4.RejectedFragments, ExpiredDatagrams: d.IPv4.ExpiredDatagrams,
			CapacityEvictions: d.IPv4.CapacityEvictions, InFlightDatagrams: uint64(d.IPv4.InFlightDatagrams),
			InFlightFragments: uint64(d.IPv4.InFlightFragments), InFlightPayloadBytes: uint64(d.IPv4.InFlightPayloadBytes),
			RejectionReasons: reasonsToProto(d.IPv4.Rejections),
		},
		Ipv6: &management.IPv6FragmentTelemetry{
			ObservedFragments: d.IPv6.ObservedFragments, CompletedDatagrams: d.IPv6.CompletedDatagrams,
			AtomicDatagrams: d.IPv6.AtomicDatagrams, RejectedFragments: d.IPv6.RejectedFragments,
			ExpiredDatagrams: d.IPv6.ExpiredDatagrams, RetainedDatagrams: uint64(d.IPv6.RetainedDatagrams),
			InFlightFragments: uint64(d.IPv6.InFlightFragments), InFlightPayloadBytes: uint64(d.IPv6.InFlightPayloadBytes),
			PoisonedDatagrams: uint64(d.IPv6.PoisonedDatagrams), RejectionReasons: reasonsToProto(d.IPv6.Rejections),
		},
	}
	if !Valid(result) {
		return nil
	}
	return result
}

// Valid qualifies the supported interpretation, preserving absence versus a
// measured zero. Public status projections should clone unknown data, not remove
// it; consumers use this check before interpreting it as a measurement.
func Valid(value *management.FragmentTelemetry) bool {
	if value == nil || value.Version != Version || value.CaptureEpoch == "" ||
		(value.Mode != ModeLive && value.Mode != ModeOfflineFinal) || value.Ipv4 == nil || value.Ipv6 == nil ||
		value.Ipv4.RejectionReasons == nil || value.Ipv6.RejectionReasons == nil {
		return false
	}
	v4, v6 := value.Ipv4, value.Ipv6
	for _, gauge := range [...]uint64{v4.InFlightDatagrams, v4.InFlightFragments, v4.InFlightPayloadBytes, v6.RetainedDatagrams, v6.InFlightFragments, v6.InFlightPayloadBytes, v6.PoisonedDatagrams} {
		if gauge > uint64(math.MaxInt) || (value.Mode == ModeOfflineFinal && gauge != 0) {
			return false
		}
	}
	return true
}

// FromProto detaches the fixed counter values for existing diagnostic displays.
// It does not combine epochs or treat rejection attempts as lost raw packets.
func FromProto(value *management.FragmentTelemetry) (capture.OfflineFragmentDiagnostics, bool) {
	if !Valid(value) {
		return capture.OfflineFragmentDiagnostics{}, false
	}
	v4, v6 := value.Ipv4, value.Ipv6
	return capture.OfflineFragmentDiagnostics{
		IPv4: capture.IPv4DefragSnapshot{
			ObservedFragments: v4.ObservedFragments, CompletedDatagrams: v4.CompletedDatagrams,
			RejectedFragments: v4.RejectedFragments, ExpiredDatagrams: v4.ExpiredDatagrams,
			CapacityEvictions: v4.CapacityEvictions, InFlightDatagrams: int(v4.InFlightDatagrams),
			InFlightFragments: int(v4.InFlightFragments), InFlightPayloadBytes: int(v4.InFlightPayloadBytes),
			Rejections: reasonsFromProto(v4.RejectionReasons),
		},
		IPv6: capture.IPv6DefragSnapshot{
			ObservedFragments: v6.ObservedFragments, CompletedDatagrams: v6.CompletedDatagrams,
			AtomicDatagrams: v6.AtomicDatagrams, RejectedFragments: v6.RejectedFragments,
			ExpiredDatagrams: v6.ExpiredDatagrams, RetainedDatagrams: int(v6.RetainedDatagrams),
			InFlightFragments: int(v6.InFlightFragments), InFlightPayloadBytes: int(v6.InFlightPayloadBytes),
			PoisonedDatagrams: int(v6.PoisonedDatagrams), Rejections: reasonsFromProto(v6.RejectionReasons),
		},
	}, true
}

func reasonsToProto(r capture.FragmentRejectionCounts) *management.FragmentRejectionReasons {
	return &management.FragmentRejectionReasons{
		Malformed: r.Malformed, OverlapConflict: r.OverlapConflict, HeaderConflict: r.HeaderConflict,
		TerminalConflict: r.TerminalConflict, Invalidated: r.Invalidated, DatagramLimit: r.DatagramLimit,
		FragmentLimit: r.FragmentLimit, PayloadLimit: r.PayloadLimit,
		DatagramFragmentLimit: r.DatagramFragmentLimit, Saturated: r.Saturated,
	}
}

func reasonsFromProto(r *management.FragmentRejectionReasons) capture.FragmentRejectionCounts {
	return capture.FragmentRejectionCounts{
		Malformed: r.Malformed, OverlapConflict: r.OverlapConflict, HeaderConflict: r.HeaderConflict,
		TerminalConflict: r.TerminalConflict, Invalidated: r.Invalidated, DatagramLimit: r.DatagramLimit,
		FragmentLimit: r.FragmentLimit, PayloadLimit: r.PayloadLimit,
		DatagramFragmentLimit: r.DatagramFragmentLimit, Saturated: r.Saturated,
	}
}
