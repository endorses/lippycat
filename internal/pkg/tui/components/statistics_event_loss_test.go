//go:build tui || all

package components

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventLossDiagnosticsKeepPopulationsAndAvailabilityDistinct(t *testing.T) {
	kind := &management.EventLossKindStatus{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_CAPTURE, CountOnly: 2, ExactEvents: 3, RangeUnits: 1, Saturated: true}
	status := &management.EventLossStatus{Version: 1, CollectorEpoch: "collector", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "dispatcher", AssignedRefusals: 17, CountersSaturated: true}, Producer: &management.EventLossProducerStatus{ProducerSessionId: "producer", LocalLossGroups: 1, Terminal: true, BatchSequenceExhausted: true, CountOnlyOverflow: true, Saturated: true, LocalPending: []*management.EventLossKindStatus{kind}, Spool: &management.EventLossSpoolStatus{Available: true, Durable: true, Closed: true, DurabilityUncertain: true, Pending: []*management.EventLossKindStatus{proto.Clone(kind).(*management.EventLossKindStatus)}, Retained: []*management.EventLossKindStatus{proto.Clone(kind).(*management.EventLossKindStatus)}, Saturated: true}}}
	before := proto.Clone(status)
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge", EventLossStatus: status}}, nil)
	status.Producer.LocalPending[0].CountOnly = 999
	view.GetDistributedStats()
	render := ansi.Strip(view.renderHunterEventLossStatus())
	for _, want := range []string{"never sum", "Dispatcher counter epoch: dispatcher", "unassigned 0; assigned 17 (not final losses)", "terminal: true; batch sequence exhausted: true", "Volatile local pending", "Spool pending", "Retained carrier observations (may overlap)", "count-only 2; exact events 3; range units 1 (lower bounds)", "last held metadata", "durable true; closed true; durability uncertain true", "lower bounds"} {
		require.Contains(t, render, want)
	}
	require.NotContains(t, render, "999")
	require.True(t, proto.Equal(before, view.distributedStats.HunterContributions[0].EventLossStatus))
	require.Equal(t, render, ansi.Strip(view.renderHunterEventLossStatus()), "render is read only")
	for _, tc := range []struct {
		name        string
		status      *management.EventLossStatus
		reported    *bool
		unavailable bool
		want        string
	}{
		{name: "no owners", status: &management.EventLossStatus{Version: 1, CollectorEpoch: "c"}, want: "no event producer owner"},
		{name: "legacy", want: "Event-loss status: unavailable"},
		{name: "future", status: &management.EventLossStatus{Version: 2, CollectorEpoch: "do not display"}, want: "unsupported version"},
		{name: "missing epoch", status: &management.EventLossStatus{Version: 1}, want: "missing collector epoch"},
		{name: "explicit unreported", status: before.(*management.EventLossStatus), reported: proto.Bool(false), want: "Event-loss status: unavailable"},
		{name: "unavailable", status: before.(*management.EventLossStatus), unavailable: true, want: "Event-loss status: unavailable"},
		{name: "measured empty", status: &management.EventLossStatus{Version: 1, CollectorEpoch: "c", Dispatcher: &management.EventDispatchRefusalStatus{CounterEpoch: "d"}, Producer: &management.EventLossProducerStatus{Spool: &management.EventLossSpoolStatus{Available: true}}}, want: "none observed"},
		{name: "spool unavailable", status: &management.EventLossStatus{Version: 1, CollectorEpoch: "c", Producer: &management.EventLossProducerStatus{Spool: &management.EventLossSpoolStatus{Pending: []*management.EventLossKindStatus{kind}}}}, want: "Spool loss observations: unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view.UpdateDistributedStats([]HunterInfo{{ID: "edge", EventLossStatus: tc.status, SourceStatsReported: tc.reported, StatsUnavailable: tc.unavailable}}, nil)
			view.GetDistributedStats()
			got := ansi.Strip(view.renderHunterEventLossStatus())
			require.Contains(t, got, tc.want)
			require.NotContains(t, got, "do not display")
		})
	}
}

func TestEventLossDiagnosticsBoundRemoteKindsAndText(t *testing.T) {
	row := &management.EventLossKindStatus{Kind: management.EventLossObservationKind_EVENT_LOSS_OBSERVATION_KIND_CAPTURE, CountOnly: 999}
	require.Contains(t, renderEventLossKinds("Pending", []*management.EventLossKindStatus{row, row}), "unavailable (duplicate kind)")
	require.NotContains(t, renderEventLossKinds("Pending", []*management.EventLossKindStatus{row, row}), "999")
	require.Contains(t, renderEventLossKinds("Pending", []*management.EventLossKindStatus{nil, {Kind: management.EventLossObservationKind(100)}}), "Unsupported kind observations: unavailable")
	view := NewStatisticsView()
	view.UpdateDistributedStats([]HunterInfo{{ID: "edge\n\x1b[31m", EventLossStatus: &management.EventLossStatus{Version: 1, CollectorEpoch: strings.Repeat("epoch", 2000) + "\n\x1b[31m", Producer: &management.EventLossProducerStatus{ProducerSessionId: strings.Repeat("session", 2000)}}}}, nil)
	view.GetDistributedStats()
	rendered := ansi.Strip(view.renderHunterEventLossStatus())
	require.NotContains(t, rendered, "\x1b")
	require.NotContains(t, rendered, "edge\n")
	require.Less(t, len(rendered), 2500)
}
