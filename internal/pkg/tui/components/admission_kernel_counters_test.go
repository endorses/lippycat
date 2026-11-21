//go:build tui || all

package components

import (
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"math"
	"strings"
	"testing"
)

func TestAdmissionKernelCounterQualificationAndActualViews(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "overflow", "read failed"} {
		t.Run(state, func(t *testing.T) {
			var metadata *management.DiagnosticCounterMetadata
			count := uint64(0)
			if state != "absent" {
				metadata = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "backend", CountersSaturated: state == "overflow"}
			}
			if state == "empty" {
				metadata = &management.DiagnosticCounterMetadata{Version: 1}
			}
			if state == "future" {
				metadata.Version = 99
			}
			if state == "maximum" || state == "overflow" {
				count = math.MaxUint64
			}
			scope := &management.MediaAdmissionScope{Domain: 1, State: "enforcing", KernelCounters: metadata, DecisionCounters: []uint64{count}, CounterReadFailed: state == "read failed"}
			status := &management.MediaAdmissionStatus{KernelLossCounters: metadata, EvidenceKernelLost: count, Scopes: []*management.MediaAdmissionScope{scope, {Domain: 2, State: "closed", KernelCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other"}, DecisionCounters: []uint64{7}}}}
			decisions := strings.Join(kernelDecisionLines(scope), "\n")
			loss := strings.Join(kernelLossLines(status), "\n")
			if state == "absent" || state == "empty" || state == "future" || state == "read failed" {
				require.Contains(t, decisions, "Kernel decision counters: unavailable")
				require.NotContains(t, decisions, "Kernel reason 0:")
			} else {
				require.Contains(t, decisions, "Kernel decision epoch: backend")
				require.Contains(t, decisions, "Kernel reason 0: "+diagnosticWorkCount(count, state == "overflow"))
			}
			if state == "absent" || state == "empty" || state == "future" {
				require.Contains(t, loss, "Kernel evidence-loss counters: unavailable")
			} else {
				require.Contains(t, loss, "Kernel evidence-loss observations: "+diagnosticWorkCount(count, state == "overflow"))
			}
			require.NotContains(t, strings.Join(kernelDecisionLines(status.Scopes[1]), "\n"), "at least")
			// Control-report diagnostics remain displayable without source heartbeat
			// statistics, including post-close status with Enabled=false.
			for _, mode := range []string{"table", "graph"} {
				n := NewNodesView()
				n.SetSize(200, 120)
				n.viewMode = mode
				n.SetProcessors([]ProcessorInfo{{Address: "root"}})
				n.selectedProcessorAddr = "root"
				n.UpdateMediaAdmission("root", status)
				n.PreparePresentation()
				n.viewport.GotoBottom()
				view := ansi.Strip(n.View())
				require.Contains(t, view, "Kernel decision epoch: other")
				require.Contains(t, view, "Kernel reason 0: 7")
				if metadata != nil {
					require.Contains(t, view, strings.Split(loss, "\n")[0])
				}
				n.SetSize(29, 7)
				n.PreparePresentation()
				require.LessOrEqual(t, strings.Count(n.View(), "\n")+1, 7)
				for _, line := range strings.Split(ansi.Strip(n.View()), "\n") {
					require.LessOrEqual(t, ansi.StringWidth(line), 29)
				}
				n.UpdateMediaAdmission("root", nil)
				n.PreparePresentation()
				require.NotContains(t, ansi.Strip(n.View()), "Kernel decision")
			}
		})
	}
}

func TestAdmissionKernelMetadataOnlyAndSanitization(t *testing.T) {
	n := NewNodesView()
	n.SetSize(180, 80)
	n.SetProcessors([]ProcessorInfo{{Address: "root"}})
	n.selectedProcessorAddr = "root"
	status := &management.MediaAdmissionStatus{KernelLossCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "backend\x1b[31m\nforged"}}
	n.UpdateMediaAdmission("root", status)
	status.KernelLossCounters.CounterEpoch = "mutated"
	n.PreparePresentation()
	view := ansi.Strip(n.View())
	require.Contains(t, view, "Kernel evidence-loss observations: 0")
	require.NotContains(t, view, "mutated")
	require.NotContains(t, view, "\nforged")
}
