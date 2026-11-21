//go:build tui || all

package components

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func signalingClockStatus(state string) *management.MediaAdmissionStatus {
	metadata := func(epoch string) *management.DiagnosticCounterMetadata {
		if state == "absent" {
			return nil
		}
		if state == "empty" {
			return &management.DiagnosticCounterMetadata{}
		}
		m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: state == epoch+" overflow"}
		if state == "empty epoch" {
			m.CounterEpoch = ""
		}
		if state == "future" {
			m.Version = 99
		}
		return m
	}
	var count uint64
	if state == "exact maximum" || strings.HasSuffix(state, " overflow") {
		count = math.MaxUint64
	}
	return &management.MediaAdmissionStatus{ClockCounters: metadata("clock"), EvidenceClockReadErrors: count, EvidenceKernelLost: 3, EvidenceRetained: 5, EvidenceCapacity: 7,
		MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}, EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "evidence"}, MediaDiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "media"}, ShadowCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "shadow"},
		Scopes: []*management.MediaAdmissionScope{{Domain: 2, State: "enforcing", ConfirmedGeneration: 11, DecisionCounters: []uint64{13}, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}, Uncertainty: &management.MediaAdmissionUncertainty{DiagnosticCounters: metadata("signaling"), UnknownCalls: 17, ConflictingHeaders: 19, FaultyPrack: 23, PartialSdp: 29, DelayedOffer: 31, ForkAmbiguity: 37, EvidenceLoss: 41, IdenticalDuplicates: count, ConflictingDuplicates: count, MalformedRseq: count, MalformedRack: count, ReplayUnrecorded: count, ReplayGuards: 43, ReplayGuardCapacity: 47, ReplayGuardBytes: 53, ReplayGuardByteLimit: 59, ReplayWindowNs: 61000000000, ReplayDegradedNs: 67000000000}},
			{Domain: 3, State: "degraded-closed", Uncertainty: &management.MediaAdmissionUncertainty{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-signaling"}}}},
	}
}

func TestAdmissionSignalingClockOwnersQualifyOnlyOccurrenceCounts(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "signaling overflow", "clock overflow"} {
		t.Run(state, func(t *testing.T) {
			value := signalingClockStatus(state)
			u := value.Scopes[0].Uncertainty
			signaling := strings.Join(signalingUncertaintyLines(u), "\n")
			clock := strings.Join(admissionClockLines(value), "\n")
			if state == "absent" || state == "empty" || state == "empty epoch" || state == "future" {
				require.Contains(t, signaling, "Signaling uncertainty counters: unavailable")
				require.NotContains(t, signaling, "Duplicate header groups:")
				require.NotContains(t, signaling, "Malformed header groups:")
				require.Contains(t, signaling, "Replay retirements unrecorded: unavailable; domain proof degraded for 1m7s")
				require.Contains(t, clock, "Monotonic clock counters: unavailable")
				require.NotContains(t, clock, "Monotonic clock read errors:")
			} else {
				var count uint64
				if state != "zero" {
					count = math.MaxUint64
				}
				prefix := ""
				if state == "signaling overflow" {
					prefix = "at least "
				}
				require.Contains(t, signaling, "Signaling uncertainty counter epoch: signaling")
				require.Contains(t, signaling, fmt.Sprintf("Duplicate header groups: identical %s%d, conflicting %s%d", prefix, count, prefix, count))
				require.Contains(t, signaling, fmt.Sprintf("Malformed header groups: RSeq %s%d, RAck %s%d", prefix, count, prefix, count))
				require.Contains(t, signaling, fmt.Sprintf("Replay retirements unrecorded: %s%d; domain proof degraded for 1m7s", prefix, count))
				prefix = ""
				if state == "clock overflow" {
					prefix = "at least "
				}
				require.Contains(t, clock, "Monotonic clock counter epoch: clock")
				require.Contains(t, clock, fmt.Sprintf("Monotonic clock read errors: %s%d", prefix, count))
			}
			require.NotContains(t, strings.Join(signalingUncertaintyLines(value.Scopes[1].Uncertainty), "\n"), "at least")
			for _, text := range []string{signaling, clock} {
				require.NotContains(t, text, "kernel")
				require.NotContains(t, text, "generation")
				require.NotContains(t, text, "unknown calls")
			}
			for _, mode := range []string{"table", "graph"} {
				n := NewNodesView()
				n.SetSize(180, 120)
				n.viewMode = mode
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge", StatsUnavailable: true, SourceStatsReported: proto.Bool(false), MediaAdmission: value}}}})
				n.selectedProcessorAddr = "root"
				n.selectedIndex = 0
				detail := n.renderMediaAdmission()
				lastState := strings.Index(detail, "RTP admission domain 3: degraded-closed")
				require.Greater(t, strings.Index(detail, "Signaling uncertainty"), lastState)
				require.Greater(t, strings.Index(detail, "Monotonic clock"), lastState)
				n.PreparePresentation()
				n.viewport.GotoBottom()
				view := ansi.Strip(n.View())
				for _, line := range strings.Split(signaling+"\n"+clock, "\n") {
					require.Contains(t, view, line)
				}
				require.Contains(t, view, "unknown calls 17")
				require.Contains(t, view, "headers 19, PRACK 23, partial SDP 29, delayed offer 31, forks 37, evidence loss 41")
				require.Contains(t, view, "Replay guards (domain/shared cap): 43/47; bytes 53/59; window 1m1s")
				n.SetSize(29, 9)
				n.PreparePresentation()
				for _, line := range strings.Split(ansi.Strip(n.View()), "\n") {
					require.LessOrEqual(t, ansi.StringWidth(line), 29)
				}
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge"}}}})
				require.Empty(t, n.renderMediaAdmission())
			}
			require.EqualValues(t, 11, value.Scopes[0].ConfirmedGeneration)
			require.EqualValues(t, 13, value.Scopes[0].DecisionCounters[0])
			require.EqualValues(t, 3, value.EvidenceKernelLost)
			for _, metadata := range []*management.DiagnosticCounterMetadata{value.MetadataCounters, value.EvidenceCounters, value.MediaDiagnosticCounters, value.ShadowCounters, value.Scopes[0].ControllerCounters} {
				require.False(t, metadata.CountersSaturated)
			}
		})
	}
}

func TestAdmissionSignalingClockDisabledOwnersSanitizeAndClear(t *testing.T) {
	for _, owner := range []string{"clock", "signaling"} {
		t.Run(owner, func(t *testing.T) {
			n := NewNodesView()
			n.SetSize(180, 80)
			n.SetProcessors([]ProcessorInfo{{Address: "root"}})
			n.selectedProcessorAddr = "root"
			n.selectedIndex = -1
			value := &management.MediaAdmissionStatus{}
			metadata := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: owner + "\n\x1b[31mepoch"}
			if owner == "clock" {
				value.ClockCounters = metadata
			} else {
				value.Scopes = []*management.MediaAdmissionScope{{Domain: 2, Uncertainty: &management.MediaAdmissionUncertainty{DiagnosticCounters: metadata}}}
			}
			n.UpdateMediaAdmission("root", value)
			metadata.CounterEpoch = "mutated"
			detail := n.renderMediaAdmission()
			require.NotEmpty(t, detail)
			require.NotContains(t, detail, "mutated")
			require.NotContains(t, detail, owner+"\n")
			require.NotContains(t, detail, "\x1b")
			if owner == "clock" {
				require.Contains(t, detail, "Monotonic clock read errors: 0")
			} else {
				require.Contains(t, detail, "Duplicate header groups: identical 0, conflicting 0")
				require.Contains(t, detail, "Malformed header groups: RSeq 0, RAck 0")
				require.Contains(t, detail, "Replay retirements unrecorded: 0")
			}
			n.UpdateMediaAdmission("root", &management.MediaAdmissionStatus{Enabled: true, Scopes: []*management.MediaAdmissionScope{{Domain: 2, Uncertainty: &management.MediaAdmissionUncertainty{}}}})
			detail = n.renderMediaAdmission()
			require.Contains(t, detail, "Monotonic clock counters: unavailable")
			require.Contains(t, detail, "Signaling uncertainty counters: unavailable")
			require.NotContains(t, detail, "Duplicate header groups:")
			n.UpdateMediaAdmission("root", nil)
			require.Empty(t, n.renderMediaAdmission())
		})
	}
}
