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

func mediaShadowStatus(state string) *management.MediaAdmissionStatus {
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
	return &management.MediaAdmissionStatus{
		MediaDiagnosticCounters: metadata("media"), ShadowCounters: metadata("shadow"),
		AttributedMediaPackets: count, DiagnosticTrackingRejected: count, MissingMediaAlerts: count, DiagnosticAttributionDropped: count,
		SampledPreSelection: count, SampledPublicationWindow: count, SampledRejectedAfterPublication: count, SampledAdmitted: count,
		SampledIncomplete: count, SampledAmbiguous: count, SampledIdentityUnavailable: count, SampledLate: count, CorrelationTrackingRejected: count,
		DiagnosticCalls: 3, SelectedAnsweredWithoutMedia: 5, CorrelationPending: 7, MediaExpectationUnknown: 11, MediaExpectationInactive: 13,
		DiagnosticObservationUncertain: 17, ShadowSampleEvery: 19, EvidenceRetained: 23, EvidenceCapacity: 29, EvidenceKernelLost: 31, EvidenceClockReadErrors: 37,
		MetadataCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "metadata"},
		EvidenceCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "evidence"},
		Scopes:           []*management.MediaAdmissionScope{{Domain: 2, ConfirmedGeneration: 41, ControllerCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "controller"}}},
	}
}

func TestAdmissionMediaShadowOwnersQualifyOnlyTheirCounters(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "media overflow", "shadow overflow"} {
		t.Run(state, func(t *testing.T) {
			status := mediaShadowStatus(state)
			media := strings.Join(mediaDiagnosticLines(status), "\n")
			shadow := strings.Join(sampledShadowLines(status), "\n")
			if state == "absent" || state == "empty" || state == "empty epoch" || state == "future" {
				require.Contains(t, media, "Media diagnostic counters: unavailable")
				require.NotContains(t, media, "attributed media packets:")
				require.Contains(t, shadow, "Sampled shadow counters: unavailable")
				require.NotContains(t, shadow, "Sampled shadow admitted:")
			} else {
				var count uint64
				if state != "zero" {
					count = math.MaxUint64
				}
				require.Contains(t, media, "Media diagnostic counter epoch: media")
				require.Contains(t, shadow, "Sampled shadow counter epoch: shadow")
				prefix := ""
				if state == "media overflow" {
					prefix = "at least "
				}
				for _, label := range []string{"attributed media packets", "tracking rejections", "missing-media alerts", "attribution drops"} {
					require.Contains(t, media, fmt.Sprintf("Media diagnostic %s: %s%d", label, prefix, count))
				}
				prefix = ""
				if state == "shadow overflow" {
					prefix = "at least "
				}
				for _, label := range []string{"pre-selection", "publication-window", "rejected after publication", "admitted", "incomplete", "ambiguous", "identity unavailable", "late", "tracking rejections"} {
					require.Contains(t, shadow, fmt.Sprintf("Sampled shadow %s: %s%d", label, prefix, count))
				}
			}
			for _, text := range []string{media, shadow} {
				require.NotContains(t, text, "pending:")
				require.NotContains(t, text, "kernel")
				require.NotContains(t, text, "clock")
				require.NotContains(t, text, "generation")
			}
			for _, mode := range []string{"table", "graph"} {
				n := NewNodesView()
				n.SetSize(180, 90)
				n.viewMode = mode
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge", StatsUnavailable: true, SourceStatsReported: proto.Bool(false), MediaAdmission: status}}}})
				n.selectedProcessorAddr = "root"
				n.selectedIndex = 0
				n.PreparePresentation()
				n.viewport.GotoBottom()
				view := ansi.Strip(n.View())
				for _, line := range strings.Split(media+"\n"+shadow, "\n") {
					require.Contains(t, view, line)
				}
				n.SetSize(27, 9)
				n.PreparePresentation()
				view = ansi.Strip(n.View())
				for _, line := range strings.Split(view, "\n") {
					require.LessOrEqual(t, ansi.StringWidth(line), 27)
				}
				n.SetProcessors([]ProcessorInfo{{Address: "root", Hunters: []HunterInfo{{ID: "edge"}}}})
				require.Empty(t, n.renderMediaAdmission())
			}
			require.EqualValues(t, 3, status.DiagnosticCalls)
			require.EqualValues(t, 7, status.CorrelationPending)
			require.EqualValues(t, 19, status.ShadowSampleEvery)
			require.EqualValues(t, 31, status.EvidenceKernelLost)
			require.EqualValues(t, 41, status.Scopes[0].ConfirmedGeneration)
			require.False(t, status.MetadataCounters.CountersSaturated)
			require.False(t, status.EvidenceCounters.CountersSaturated)
			require.False(t, status.Scopes[0].ControllerCounters.CountersSaturated)
		})
	}
}

func TestAdmissionMediaShadowIndependentDisabledSnapshotsAndSanitizedEpochs(t *testing.T) {
	for _, owner := range []string{"media", "shadow"} {
		t.Run(owner, func(t *testing.T) {
			n := NewNodesView()
			n.SetSize(180, 80)
			n.SetProcessors([]ProcessorInfo{{Address: "root"}})
			n.selectedProcessorAddr = "root"
			n.selectedIndex = -1
			value := &management.MediaAdmissionStatus{}
			metadata := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: owner + "\n\x1b[31mepoch"}
			if owner == "media" {
				value.MediaDiagnosticCounters = metadata
			} else {
				value.ShadowCounters = metadata
			}
			n.UpdateMediaAdmission("root", value)
			metadata.CounterEpoch = "mutated"
			detail := n.renderMediaAdmission()
			require.NotEmpty(t, detail)
			require.NotContains(t, detail, "mutated")
			require.NotContains(t, detail, owner+"\n")
			require.NotContains(t, detail, "\x1b")
			if owner == "media" {
				require.Contains(t, detail, "Media diagnostic attributed media packets: 0")
				require.Contains(t, detail, "Sampled shadow counters: unavailable")
			} else {
				require.Contains(t, detail, "Sampled shadow admitted: 0")
				require.Contains(t, detail, "Media diagnostic counters: unavailable")
			}
			n.UpdateMediaAdmission("root", &management.MediaAdmissionStatus{Enabled: true})
			detail = n.renderMediaAdmission()
			require.Contains(t, detail, "Media diagnostic counters: unavailable")
			require.Contains(t, detail, "Sampled shadow counters: unavailable")
			n.UpdateMediaAdmission("root", nil)
			require.Empty(t, n.renderMediaAdmission())
		})
	}
}

func TestAdmissionMediaShadowSummariesFollowOperationalScopeState(t *testing.T) {
	n := NewNodesView()
	n.SetSize(160, 30)
	n.SetProcessors([]ProcessorInfo{{Address: "root", ConnectionState: ProcessorConnectionStateConnected}})
	n.selectedProcessorAddr = "root"
	n.selectedIndex = -1
	status := mediaShadowStatus("zero")
	status.Enabled = true
	status.Scopes[0].State = "enforcing"
	status.Scopes = append(status.Scopes, &management.MediaAdmissionScope{Domain: 3, State: "degraded-closed"})
	n.UpdateMediaAdmission("root", status)
	detail := n.renderMediaAdmission()
	firstState := strings.Index(detail, "RTP admission domain 2: enforcing")
	lastState := strings.Index(detail, "RTP admission domain 3: degraded-closed")
	require.NotEqual(t, -1, firstState)
	require.Greater(t, lastState, firstState)
	for _, label := range []string{"Metadata pending:", "Evidence retained/capacity:", "Media diagnostic counter epoch:", "Sampled shadow counter epoch:"} {
		require.Greater(t, strings.Index(detail, label), lastState, label+" must follow admission state")
	}
	n.PreparePresentation()
	require.Contains(t, ansi.Strip(n.View()), "RTP admission domain 2: enforcing")
}
