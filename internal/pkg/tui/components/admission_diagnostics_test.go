//go:build tui || all

package components

import (
	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"math"
	"strings"
	"testing"
)

func TestAdmissionStoreDiagnosticsQualifyOwnersAndKeepGaugesExact(t *testing.T) {
	for _, state := range []string{"nil", "empty", "future", "zero", "maximum", "overflow"} {
		t.Run(state, func(t *testing.T) {
			m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "rules\nepoch", CountersSaturated: state == "overflow"}
			if state == "nil" {
				m = nil
			}
			if state == "empty" {
				m.CounterEpoch = ""
			}
			if state == "future" {
				m.Version = 99
			}
			var count uint64
			if state == "maximum" || state == "overflow" {
				count = math.MaxUint64
			}
			h := types.HunterInfo{ID: "edge", StatsUnavailable: true, SourceStatsReported: boolPtrAdmission(false), LearnedRules: &management.LearnedRuleStatus{DiagnosticCounters: m, Expired: count, Bindings: 3}, MediaRules: &management.MediaRuleStatus{DiagnosticCounters: m, Rules: 4}, MediaAdmission: &management.MediaAdmissionStatus{Enabled: true, MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"}, MetadataSelectedRejected: 7, PendingDialogs: 5}}
			n := NewNodesView()
			n.SetSize(160, 80)
			n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{h}}})
			n.selectedProcessorAddr = "root"
			n.selectedIndex = 0
			n.updateViewportContent()
			rules := n.renderRuleStoreDiagnostics()
			admission := n.renderMediaAdmission()
			require.Contains(t, rules, "bindings 3")
			require.Contains(t, admission, "dialogs 5")
			require.Contains(t, admission, "Metadata selected rejections: 7")
			require.NotContains(t, admission, "at least")
			if state == "nil" || state == "empty" || state == "future" {
				require.Contains(t, rules, "counters: unavailable")
				require.NotContains(t, rules, "rule expiries:")
			} else {
				require.Contains(t, rules, "Learned rule expiries: ")
				require.Contains(t, rules, "alias of learned rule store; not additive")
				require.NotContains(t, rules, "rules\nepoch")
				require.Equal(t, state == "overflow", strings.Contains(rules, "at least"))
			}
			n.PreparePresentation()
			n.viewport.GotoBottom()
			view := ansi.Strip(n.View())
			require.Contains(t, view, "Metadata selected rejections: 7")
			n.SetSize(25, 8)
			n.PreparePresentation()
			view = ansi.Strip(n.View())
			for _, line := range strings.Split(view, "\n") {
				require.LessOrEqual(t, ansi.StringWidth(line), 25)
			}
			n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge"}}}})
			require.Empty(t, n.renderRuleStoreDiagnostics())
			require.Empty(t, n.renderMediaAdmission())
		})
	}
}
func boolPtrAdmission(v bool) *bool { return &v }
