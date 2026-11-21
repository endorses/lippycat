//go:build tui || all

package components

import (
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/tui/components/nodesview"
	"google.golang.org/protobuf/proto"
)

// UpdateMediaAdmission keeps diagnostics only for nodes already present in the
// view. The private copy cannot be mutated by a remote callback after delivery.
func (n *NodesView) UpdateMediaAdmission(address string, status *management.MediaAdmissionStatus) {
	present := false
	for _, processor := range n.processors {
		if processor.Address == address {
			present = true
			break
		}
	}
	if !present {
		return
	}
	if n.mediaAdmission == nil {
		n.mediaAdmission = make(map[string]*management.MediaAdmissionStatus)
	}
	if status == nil {
		delete(n.mediaAdmission, address)
	} else {
		n.mediaAdmission[address] = proto.Clone(status).(*management.MediaAdmissionStatus)
	}
	n.updateViewportContent()
}

func (n *NodesView) renderMediaAdmission() string {
	var status *management.MediaAdmissionStatus
	if hunter := n.GetSelectedHunter(); hunter != nil {
		status = hunter.MediaAdmission
	} else {
		status = n.mediaAdmission[n.selectedProcessorAddr]
	}
	if status == nil {
		return ""
	}
	if !status.Enabled && status.MetadataCounters == nil && status.EvidenceCounters == nil && status.MediaDiagnosticCounters == nil && status.ShadowCounters == nil && status.ClockCounters == nil && status.KernelLossCounters == nil {
		scopeReported := false
		for _, scope := range status.Scopes {
			scopeReported = scopeReported || scope.GetKernelCounters() != nil || scope.GetControllerCounters() != nil || scope.GetUncertainty().GetDiagnosticCounters() != nil
		}
		if !scopeReported {
			return ""
		}
	}
	var text strings.Builder
	for _, scope := range status.Scopes {
		if scope == nil {
			continue
		}
		u := scope.GetUncertainty()
		lines := []string{
			fmt.Sprintf("RTP admission domain %d: %s; unknown calls %d; degraded %s", scope.Domain, scope.State, u.GetUnknownCalls(), time.Duration(scope.DegradedDurationNs).Round(time.Millisecond)),
			fmt.Sprintf("Reasons (overlap): headers %d, PRACK %d, partial SDP %d, delayed offer %d, forks %d, evidence loss %d", u.GetConflictingHeaders(), u.GetFaultyPrack(), u.GetPartialSdp(), u.GetDelayedOffer(), u.GetForkAmbiguity(), u.GetEvidenceLoss()),
		}
		if u.GetReplayWindowNs() > 0 {
			lines = append(lines,
				fmt.Sprintf("Replay guards (domain/shared cap): %d/%d; bytes %d/%d; window %s", u.GetReplayGuards(), u.GetReplayGuardCapacity(), u.GetReplayGuardBytes(), u.GetReplayGuardByteLimit(), time.Duration(u.GetReplayWindowNs()).Round(time.Millisecond)),
			)
		}
		for _, line := range lines {
			text.WriteString(nodesview.TruncateString(line, n.width))
			text.WriteByte('\n')
		}
	}
	// Keep operational admission state ahead of cumulative diagnostics so a
	// bounded viewport does not hide it when another counter group is added.
	for _, scope := range status.Scopes {
		if scope == nil {
			continue
		}
		lines := []string{fmt.Sprintf("Admission diagnostics domain %d", scope.Domain)}
		lines = append(lines, signalingUncertaintyLines(scope.GetUncertainty())...)
		lines = append(lines, admissionControllerLines(scope)...)
		lines = append(lines, kernelDecisionLines(scope)...)
		for _, line := range lines {
			text.WriteString(nodesview.TruncateString(line, n.width))
			text.WriteByte('\n')
		}
	}
	lines := append(metadataStoreLines(status), evidenceReaderLines(status)...)
	lines = append(lines, mediaDiagnosticLines(status)...)
	lines = append(lines, sampledShadowLines(status)...)
	lines = append(lines, admissionClockLines(status)...)
	lines = append(lines, kernelLossLines(status)...)
	for _, line := range lines {
		text.WriteString(nodesview.TruncateString(line, n.width))
		text.WriteByte('\n')
	}
	return text.String()
}

func signalingUncertaintyLines(value *management.MediaAdmissionUncertainty) []string {
	m := value.GetDiagnosticCounters()
	degraded := time.Duration(value.GetReplayDegradedNs()).Round(time.Millisecond)
	if !processorcount.ValidMetadata(m) {
		lines := []string{"Signaling uncertainty counters: unavailable"}
		if value.GetReplayWindowNs() > 0 || value.GetReplayDegradedNs() > 0 {
			lines = append(lines, fmt.Sprintf("Replay retirements unrecorded: unavailable; domain proof degraded for %s", degraded))
		}
		return lines
	}
	count := func(value uint64) string { return diagnosticWorkCount(value, m.CountersSaturated) }
	return []string{
		"Signaling uncertainty counter epoch: " + sanitizeEventText(m.CounterEpoch),
		fmt.Sprintf("Duplicate header groups: identical %s, conflicting %s", count(value.GetIdenticalDuplicates()), count(value.GetConflictingDuplicates())),
		fmt.Sprintf("Malformed header groups: RSeq %s, RAck %s", count(value.GetMalformedRseq()), count(value.GetMalformedRack())),
		fmt.Sprintf("Replay retirements unrecorded: %s; domain proof degraded for %s", count(value.GetReplayUnrecorded()), degraded),
	}
}

func admissionClockLines(status *management.MediaAdmissionStatus) []string {
	m := status.ClockCounters
	if !processorcount.ValidMetadata(m) {
		return []string{"Monotonic clock counters: unavailable"}
	}
	return []string{
		"Monotonic clock counter epoch: " + sanitizeEventText(m.CounterEpoch),
		"Monotonic clock read errors: " + diagnosticWorkCount(status.EvidenceClockReadErrors, m.CountersSaturated),
	}
}

func mediaDiagnosticLines(status *management.MediaAdmissionStatus) []string {
	m := status.MediaDiagnosticCounters
	if !processorcount.ValidMetadata(m) {
		return []string{"Media diagnostic counters: unavailable"}
	}
	lines := []string{"Media diagnostic counter epoch: " + sanitizeEventText(m.CounterEpoch)}
	for _, counter := range []struct {
		label string
		value uint64
	}{
		{"attributed media packets", status.AttributedMediaPackets},
		{"tracking rejections", status.DiagnosticTrackingRejected},
		{"missing-media alerts", status.MissingMediaAlerts},
		{"attribution drops", status.DiagnosticAttributionDropped},
	} {
		lines = append(lines, "Media diagnostic "+counter.label+": "+diagnosticWorkCount(counter.value, m.CountersSaturated))
	}
	return append(lines, "Media diagnostics are observations; not unique packet losses.")
}

func sampledShadowLines(status *management.MediaAdmissionStatus) []string {
	m := status.ShadowCounters
	if !processorcount.ValidMetadata(m) {
		return []string{"Sampled shadow counters: unavailable"}
	}
	lines := []string{"Sampled shadow counter epoch: " + sanitizeEventText(m.CounterEpoch)}
	for _, counter := range []struct {
		label string
		value uint64
	}{
		{"pre-selection", status.SampledPreSelection}, {"publication-window", status.SampledPublicationWindow},
		{"rejected after publication", status.SampledRejectedAfterPublication}, {"admitted", status.SampledAdmitted},
		{"incomplete", status.SampledIncomplete}, {"ambiguous", status.SampledAmbiguous},
		{"identity unavailable", status.SampledIdentityUnavailable}, {"late", status.SampledLate},
		{"tracking rejections", status.CorrelationTrackingRejected},
	} {
		lines = append(lines, "Sampled shadow "+counter.label+": "+diagnosticWorkCount(counter.value, m.CountersSaturated))
	}
	return append(lines, "Sampled observations only; not all-traffic totals or admission authority.")
}

func evidenceReaderLines(status *management.MediaAdmissionStatus) []string {
	lines := []string{fmt.Sprintf("Evidence retained/capacity: %d/%d; incomplete: %t", status.EvidenceRetained, status.EvidenceCapacity, status.EvidenceIncomplete)}
	m := status.EvidenceCounters
	if !processorcount.ValidMetadata(m) {
		return append(lines, "Evidence reader counters: unavailable")
	}
	lines = append(lines, "Evidence reader counter epoch: "+sanitizeEventText(m.CounterEpoch))
	for _, counter := range []struct {
		label string
		value uint64
	}{
		{"received", status.EvidenceReceived}, {"overwritten", status.EvidenceOverwritten},
		{"malformed", status.EvidenceMalformed}, {"read errors", status.EvidenceReadErrors},
	} {
		lines = append(lines, "Evidence "+counter.label+": "+diagnosticWorkCount(counter.value, m.CountersSaturated))
	}
	return lines
}

func admissionControllerLines(scope *management.MediaAdmissionScope) []string {
	m := scope.ControllerCounters
	if !processorcount.ValidMetadata(m) {
		return []string{"Controller counters: unavailable"}
	}
	lines := []string{"Controller counter epoch: " + sanitizeEventText(m.CounterEpoch)}
	for _, counter := range []struct {
		label string
		value uint64
	}{
		{"update errors", scope.UpdateErrors}, {"control errors", scope.ControlErrors},
		{"recoveries", scope.Recoveries}, {"stale updates", scope.StaleUpdates},
	} {
		lines = append(lines, "Controller "+counter.label+": "+diagnosticWorkCount(counter.value, m.CountersSaturated))
	}
	return lines
}

func metadataStoreLines(status *management.MediaAdmissionStatus) []string {
	lines := []string{fmt.Sprintf("Metadata pending: dialogs %d, endpoints %d, bytes %d", status.PendingDialogs, status.PendingEndpoints, status.PendingBytes)}
	m := status.MetadataCounters
	if !processorcount.ValidMetadata(m) {
		return append(lines, "Metadata store counters: unavailable")
	}
	lines = append(lines, "Metadata store counter epoch: "+sanitizeEventText(m.CounterEpoch))
	for _, counter := range []struct {
		label string
		value uint64
	}{
		{"evictions", status.MetadataEvicted}, {"expiries", status.MetadataExpired},
		{"rejections", status.MetadataRejected}, {"promotion misses", status.PromotionMisses},
		{"promotions", status.MetadataPromotions}, {"selected rejections", status.MetadataSelectedRejected},
	} {
		lines = append(lines, "Metadata "+counter.label+": "+diagnosticWorkCount(counter.value, m.CountersSaturated))
	}
	return lines
}

func (n *NodesView) renderRuleStoreDiagnostics() string {
	h := n.GetSelectedHunter()
	if h == nil {
		return ""
	}
	var lines []string
	if v := h.LearnedRules; v != nil {
		lines = append(lines, fmt.Sprintf("Learned rule gauges: bindings %d, selectors %d, bytes %d", v.Bindings, v.Selectors, v.Bytes))
		lines = append(lines, ruleStoreLines("Learned", v.DiagnosticCounters, v.Expired, v.StaleUpdates, v.Resyncs, v.CandidateOverflows, v.CapacityRejections)...)
	}
	if v := h.MediaRules; v != nil {
		lines = append(lines, fmt.Sprintf("Media rule gauges: rules %d, endpoints %d, bytes %d", v.Rules, v.Endpoints, v.Bytes))
		if h.LearnedRules != nil && processorcount.ValidMetadata(v.DiagnosticCounters) && processorcount.ValidMetadata(h.LearnedRules.DiagnosticCounters) && v.DiagnosticCounters.CounterEpoch == h.LearnedRules.DiagnosticCounters.CounterEpoch {
			lines = append(lines, "Media rule counters: alias of learned rule store; not additive")
		} else {
			lines = append(lines, ruleStoreLines("Media", v.DiagnosticCounters, v.Expired, v.StaleUpdates, v.Resyncs, v.CandidateOverflows, v.CapacityRejections)...)
		}
	}
	var text strings.Builder
	for _, line := range lines {
		text.WriteString(nodesview.TruncateString(line, n.width))
		text.WriteByte('\n')
	}
	return text.String()
}

func ruleStoreLines(label string, metadata *management.DiagnosticCounterMetadata, values ...uint64) []string {
	if !processorcount.ValidMetadata(metadata) {
		return []string{label + " rule counters: unavailable"}
	}
	lines := []string{label + " rule counter epoch: " + sanitizeEventText(metadata.CounterEpoch)}
	for i, name := range []string{"expiries", "stale updates", "resyncs", "candidate overflows", "capacity rejections"} {
		lines = append(lines, label+" rule "+name+": "+diagnosticWorkCount(values[i], metadata.CountersSaturated))
	}
	return lines
}
