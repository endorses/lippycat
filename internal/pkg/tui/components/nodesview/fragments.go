//go:build tui || all

package nodesview

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// FragmentDiagnosticLines describes one current capture snapshot. Counts retain
// their family and units; rejection saturation qualifies only total/reasons.
func FragmentDiagnosticLines(value *management.FragmentTelemetry, available bool) []string {
	if !available || !fragmenttelemetry.Valid(value) {
		return []string{"Fragments: unavailable"}
	}
	epoch := TruncateString(cleanFragmentText(value.CaptureEpoch), 80)
	v4, v6 := value.Ipv4, value.Ipv6
	return []string{
		fmt.Sprintf("Fragments: %s; capture epoch %s", value.Mode, epoch),
		fmt.Sprintf("IPv4: %d observed attempts; %d completed datagrams; %s rejected attempts; %d expired datagrams; %d capacity evictions", v4.ObservedFragments, v4.CompletedDatagrams, fragmentCount(v4.RejectedFragments, v4.RejectionReasons.Saturated), v4.ExpiredDatagrams, v4.CapacityEvictions),
		fmt.Sprintf("IPv4 retained: %d datagrams; %d fragments; %d payload bytes", v4.InFlightDatagrams, v4.InFlightFragments, v4.InFlightPayloadBytes),
		"IPv4 reasons: " + fragmentReasons(v4.RejectionReasons),
		fmt.Sprintf("IPv6: %d observed attempts; %d completed datagrams; %d atomic datagrams; %s rejected attempts; %d expired datagrams", v6.ObservedFragments, v6.CompletedDatagrams, v6.AtomicDatagrams, fragmentCount(v6.RejectedFragments, v6.RejectionReasons.Saturated), v6.ExpiredDatagrams),
		fmt.Sprintf("IPv6 retained: %d datagrams; %d fragments; %d payload bytes; %d poisoned datagrams", v6.RetainedDatagrams, v6.InFlightFragments, v6.InFlightPayloadBytes, v6.PoisonedDatagrams),
		"IPv6 reasons: " + fragmentReasons(v6.RejectionReasons),
	}
}

func fragmentCount(count uint64, lowerBound bool) string {
	if lowerBound {
		return fmt.Sprintf("at least %d", count)
	}
	return fmt.Sprintf("%d", count)
}

func fragmentReasons(r *management.FragmentRejectionReasons) string {
	qualifier := ""
	if r.Saturated {
		qualifier = "lower bounds; "
	}
	return fmt.Sprintf("%smalformed=%d overlap_conflict=%d header_conflict=%d terminal_conflict=%d invalidated=%d datagram_limit=%d fragment_limit=%d payload_limit=%d datagram_fragment_limit=%d", qualifier, r.Malformed, r.OverlapConflict, r.HeaderConflict, r.TerminalConflict, r.Invalidated, r.DatagramLimit, r.FragmentLimit, r.PayloadLimit, r.DatagramFragmentLimit)
}

func cleanFragmentText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
}

func renderFragmentSnapshots(hunters []types.HunterInfo, width int) string {
	if len(hunters) == 0 {
		return ""
	}
	var result strings.Builder
	result.WriteString("\nFragment reconstruction (per capture; not raw packet drops)\n")
	for _, hunter := range hunters {
		fmt.Fprintf(&result, "  %s [%s]\n", cleanFragmentText(hunter.ID), cleanFragmentText(hunter.ProcessorAddr))
		available := !hunter.StatsUnavailable && (hunter.SourceStatsReported == nil || *hunter.SourceStatsReported)
		for _, line := range FragmentDiagnosticLines(hunter.Fragments, available) {
			fmt.Fprintf(&result, "    %s\n", line)
		}
	}
	return ansi.Hardwrap(result.String(), max(1, width), true)
}

func fragmentHunters(processors []ProcessorInfo, hunters []types.HunterInfo) []types.HunterInfo {
	if len(hunters) != 0 {
		return hunters
	}
	var result []types.HunterInfo
	for _, processor := range processors {
		result = append(result, processor.Hunters...)
	}
	return result
}
