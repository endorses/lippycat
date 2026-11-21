// Package admissiontelemetry adapts neutral snapshots to management transport.
package admissiontelemetry

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
)

func ToProtoPointer(snapshot *mediaadmission.Snapshot) *management.MediaAdmissionStatus {
	if snapshot == nil {
		return nil
	}
	return ToProto(*snapshot)
}
func ToProto(s mediaadmission.Snapshot) *management.MediaAdmissionStatus {
	p := &management.MediaAdmissionStatus{Enabled: s.Enabled, ConfiguredMode: string(s.ConfiguredMode), FailurePolicy: string(s.FailurePolicy), EndpointCapacity: uint64(s.EndpointCapacity), PendingDialogs: uint64(s.Metadata.Dialogs), PendingEndpoints: uint64(s.Metadata.Endpoints), PendingBytes: uint64(s.Metadata.Bytes), MetadataEvicted: s.Metadata.Evicted, MetadataExpired: s.Metadata.Expired, MetadataRejected: s.Metadata.Rejected, PromotionMisses: s.Metadata.PromotionMisses, MetadataPromotions: s.Metadata.Promotions, EvidenceReceived: s.Evidence.Received, EvidenceOverwritten: s.Evidence.Overwritten, EvidenceMalformed: s.Evidence.Malformed, EvidenceReadErrors: s.Evidence.ReadErrors, EvidenceRetained: uint64(s.Evidence.Retained), EvidenceCapacity: uint64(s.Evidence.Capacity), EvidenceIncomplete: s.Evidence.Incomplete, DiagnosticCalls: uint64(s.Media.Tracked), SelectedAnsweredWithoutMedia: uint64(s.Media.SelectedAnsweredWithoutMedia), AttributedMediaPackets: s.Media.AttributedPackets, DiagnosticTrackingRejected: s.Media.TrackingRejected}
	p.MetadataSelectedRejected = s.Metadata.SelectedRejected
	if s.Metadata.CounterEpoch != "" {
		p.MetadataCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Metadata.CounterEpoch, CountersSaturated: s.Metadata.CountersSaturated}
	}
	if s.Evidence.CounterEpoch != "" {
		p.EvidenceCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Evidence.CounterEpoch, CountersSaturated: s.Evidence.CountersSaturated}
	}
	if s.Media.CounterEpoch != "" {
		p.MediaDiagnosticCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Media.CounterEpoch, CountersSaturated: s.Media.CountersSaturated}
	}
	if s.Shadow.CounterEpoch != "" {
		p.ShadowCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Shadow.CounterEpoch, CountersSaturated: s.Shadow.CountersSaturated}
	}
	if s.Evidence.ClockCounterEpoch != "" {
		p.ClockCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Evidence.ClockCounterEpoch, CountersSaturated: s.Evidence.ClockCountersSaturated}
	}
	if s.Evidence.KernelCounterEpoch != "" {
		p.KernelLossCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.Evidence.KernelCounterEpoch, CountersSaturated: s.Evidence.KernelCountersSaturated}
	}
	p.ShadowSampleEvery = uint64(s.Evidence.SampleEvery)
	p.EvidenceKernelLost = s.Evidence.KernelLost
	p.SampledPreSelection = s.Shadow.Preselection
	p.SampledPublicationWindow = s.Shadow.PublicationWindow
	p.SampledRejectedAfterPublication = s.Shadow.RejectedAfterPublication
	p.SampledAdmitted = s.Shadow.Admitted
	p.SampledIncomplete = s.Shadow.Incomplete
	p.SampledAmbiguous = s.Shadow.Ambiguous
	p.SampledIdentityUnavailable = s.Shadow.TooLarge
	p.SampledLate = s.Shadow.Late
	p.CorrelationTrackingRejected = s.Shadow.TrackingRejected
	p.CorrelationPending = uint64(s.Shadow.Pending)
	p.MediaExpectationUnknown = uint64(s.Media.UnknownExpectation)
	p.MediaExpectationInactive = uint64(s.Media.InactiveSelected)
	p.MissingMediaAlerts = s.Media.Alerts
	p.DiagnosticAttributionDropped = s.Media.AttributionDropped
	p.DiagnosticObservationUncertain = uint64(s.Media.ObservationUncertain)
	p.EvidenceClockReadErrors = s.Evidence.ClockReadErrors
	for _, s := range s.Scopes {
		v := &management.MediaAdmissionScope{Domain: uint32(s.Domain), State: string(s.State), ConfirmedMode: uint32(s.LastConfirmed.Mode), ConfirmedGeneration: s.LastConfirmed.Generation, ControlUncertain: s.ControlUncertain, DesiredGeneration: s.DesiredGeneration, InstalledGeneration: s.InstalledGeneration, Owners: uint64(s.Owners), DesiredEndpoints: uint64(s.DesiredEndpoints), InstalledEndpoints: uint64(s.InstalledEndpoints), PendingUpdates: uint64(s.PendingUpdates), UpdateErrors: s.UpdateErrors, ControlErrors: s.ControlErrors, Recoveries: s.Recoveries, StaleUpdates: s.StaleUpdates, OpenDurationNs: uint64(s.OpenDuration), DecisionCounters: append([]uint64(nil), s.Counters[:]...), CounterReadFailed: s.CounterReadFailed}
		if s.DecisionCounterEpoch != "" && !s.CounterReadFailed {
			v.KernelCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.DecisionCounterEpoch, CountersSaturated: s.DecisionCountersSaturated}
		}
		if s.CounterEpoch != "" {
			v.ControllerCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: s.CounterEpoch, CountersSaturated: s.CountersSaturated}
		}
		v.DegradedDurationNs = uint64(s.DegradedDuration)
		u := s.Uncertainty
		v.Uncertainty = &management.MediaAdmissionUncertainty{UnknownCalls: u.UnknownCalls, ConflictingHeaders: u.Reasons[mediaadmission.ReasonConflictingHeaders], FaultyPrack: u.Reasons[mediaadmission.ReasonFaultyPRACK], PartialSdp: u.Reasons[mediaadmission.ReasonPartialSDP], DelayedOffer: u.Reasons[mediaadmission.ReasonDelayedOffer], ForkAmbiguity: u.Reasons[mediaadmission.ReasonForkAmbiguity], EvidenceLoss: u.Reasons[mediaadmission.ReasonEvidenceLoss], IdenticalDuplicates: u.IdenticalDuplicates, ConflictingDuplicates: u.ConflictingDuplicates, MalformedRseq: u.MalformedRSeq, MalformedRack: u.MalformedRAck, ReplayGuards: u.ReplayGuards, ReplayGuardCapacity: u.ReplayGuardCapacity, ReplayGuardBytes: u.ReplayGuardBytes, ReplayGuardByteLimit: u.ReplayGuardByteLimit, ReplayWindowNs: u.ReplayWindowNanos, ReplayUnrecorded: u.ReplayUnrecorded, ReplayDegradedNs: u.ReplayDegradedNanos}
		if u.CounterEpoch != "" {
			v.Uncertainty.DiagnosticCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: u.CounterEpoch, CountersSaturated: u.CountersSaturated}
		}
		if s.Reason != "" {
			v.Reason = "admission synchronization failed"
		}
		if !s.DegradedSince.IsZero() {
			v.DegradedSinceUnixNs = s.DegradedSince.UnixNano()
		}
		if !s.PublicationStarted.IsZero() {
			v.PublicationStartedUnixNs = s.PublicationStarted.UnixNano()
		}
		if !s.LastPublished.IsZero() {
			v.LastPublishedUnixNs = s.LastPublished.UnixNano()
		}
		p.Scopes = append(p.Scopes, v)
	}
	return p
}
