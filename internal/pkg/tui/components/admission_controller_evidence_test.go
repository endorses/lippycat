//go:build tui || all

package components

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestAdmissionControllerEvidenceOwnersQualifyOnlyTheirCounters(t *testing.T) {
	for _, state := range []string{"absent", "empty epoch", "future", "zero", "exact maximum", "evidence overflow", "controller overflow"} {
		t.Run(state, func(t *testing.T) {
			metadata := func(epoch string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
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
			var value uint64
			if state == "exact maximum" || strings.HasSuffix(state, " overflow") {
				value = math.MaxUint64
			}
			status := &management.MediaAdmissionStatus{Enabled: true, EvidenceCounters: metadata("evidence"), EvidenceReceived: value, EvidenceOverwritten: value, EvidenceMalformed: value, EvidenceReadErrors: value, EvidenceRetained: 3, EvidenceCapacity: 8, EvidenceIncomplete: true, EvidenceKernelLost: 11, EvidenceClockReadErrors: 13,
				Scopes: []*management.MediaAdmissionScope{{Domain: 7, State: "enforcing", ControllerCounters: metadata("controller"), UpdateErrors: value, ControlErrors: value, Recoveries: value, StaleUpdates: value, ConfirmedGeneration: 17, DesiredGeneration: 19, InstalledGeneration: 23, Owners: 5, DesiredEndpoints: 29, InstalledEndpoints: 31, PendingUpdates: 37, DecisionCounters: []uint64{41}, ControlUncertain: true, Uncertainty: &management.MediaAdmissionUncertainty{UnknownCalls: 2}},
					{Domain: 8, State: "enforcing", ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-domain"}, Recoveries: 43}}}
			evidence := strings.Join(evidenceReaderLines(status), "\n")
			controller := strings.Join(admissionControllerLines(status.Scopes[0]), "\n")
			require.Contains(t, evidence, "Evidence retained/capacity: 3/8; incomplete: true")
			if state == "absent" || state == "empty epoch" || state == "future" {
				require.Contains(t, evidence, "Evidence reader counters: unavailable")
				require.NotContains(t, evidence, "Evidence received:")
				require.Contains(t, controller, "Controller counters: unavailable")
				require.NotContains(t, controller, "Controller recoveries:")
			} else {
				require.Contains(t, evidence, "Evidence reader counter epoch: evidence")
				require.Contains(t, controller, "Controller counter epoch: controller")
				prefix := ""
				if state == "evidence overflow" {
					prefix = "at least "
				}
				for _, label := range []string{"received", "overwritten", "malformed", "read errors"} {
					require.Contains(t, evidence, fmt.Sprintf("Evidence %s: %s%d", label, prefix, value))
				}
				prefix = ""
				if state == "controller overflow" {
					prefix = "at least "
				}
				for _, label := range []string{"update errors", "control errors", "recoveries", "stale updates"} {
					require.Contains(t, controller, fmt.Sprintf("Controller %s: %s%d", label, prefix, value))
				}
			}
			require.NotContains(t, strings.Join(admissionControllerLines(status.Scopes[1]), "\n"), "at least")
			require.NotContains(t, controller, "generation")
			require.NotContains(t, controller, "decision")
			require.NotContains(t, evidence, "kernel")
			require.NotContains(t, evidence, "clock")
			for _, mode := range []string{"table", "graph"} {
				n := NewNodesView()
				n.SetSize(180, 80)
				n.viewMode = mode
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge", StatsUnavailable: true, SourceStatsReported: proto.Bool(false), MediaAdmission: status}}}})
				n.selectedProcessorAddr = "root"
				n.selectedIndex = 0
				n.PreparePresentation()
				n.viewport.GotoBottom()
				view := ansi.Strip(n.View())
				require.Contains(t, view, "Evidence retained/capacity: 3/8; incomplete: true")
				require.Contains(t, view, "Controller recoveries: 43")
				require.Contains(t, view, "unknown calls 2")
				n.SetSize(26, 9)
				n.PreparePresentation()
				view = ansi.Strip(n.View())
				for _, line := range strings.Split(view, "\n") {
					require.LessOrEqual(t, ansi.StringWidth(line), 26)
				}
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []types.HunterInfo{{ID: "edge"}}}})
				require.Empty(t, n.renderMediaAdmission())
			}
			require.EqualValues(t, 17, status.Scopes[0].ConfirmedGeneration)
			require.EqualValues(t, 41, status.Scopes[0].DecisionCounters[0])
			require.EqualValues(t, 11, status.EvidenceKernelLost)
			require.EqualValues(t, 13, status.EvidenceClockReadErrors)
		})
	}
}

func TestAdmissionControllerEvidenceDisabledSnapshotAndSanitizedEpochs(t *testing.T) {
	n := NewNodesView()
	n.SetSize(180, 80)
	n.SetProcessors([]ProcessorInfo{{Address: "root"}})
	n.selectedProcessorAddr = "root"
	n.selectedIndex = -1
	value := &management.MediaAdmissionStatus{EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "evidence\n\x1b[31mprivate"}, Scopes: []*management.MediaAdmissionScope{{Domain: 3, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller\nprivate"}}}}
	n.UpdateMediaAdmission("root", value)
	value.EvidenceCounters.CounterEpoch = "mutated"
	value.Scopes[0].ControllerCounters.CounterEpoch = "mutated"
	detail := n.renderMediaAdmission()
	require.Contains(t, detail, "Evidence received: 0")
	require.Contains(t, detail, "Controller recoveries: 0")
	require.NotContains(t, detail, "mutated")
	require.NotContains(t, detail, "evidence\n")
	require.NotContains(t, detail, "\x1b")
	n.UpdateMediaAdmission("root", nil)
	require.Empty(t, n.renderMediaAdmission())
	n.UpdateMediaAdmission("root", &management.MediaAdmissionStatus{Scopes: []*management.MediaAdmissionScope{{Domain: 3, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "only-controller"}}}})
	require.Contains(t, n.renderMediaAdmission(), "Controller counter epoch: only-controller")
}
