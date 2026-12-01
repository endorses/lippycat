//go:build tui || all

package nodesview

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// fitCell pads terminal cells, never ANSI bytes or Unicode code points.
func fitCell(value string, width int) string {
	value = TruncateString(value, width)
	return value + strings.Repeat(" ", max(0, width-lipgloss.Width(value)))
}

func cellAccent(value string, changed, quiet bool, background lipgloss.Color) string {
	if !changed || quiet {
		return value
	}
	return lipgloss.NewStyle().Bold(true).Background(background).Foreground(themes.SolarizedBase3).Render(value)
}

func changeAccent(value string, changed, quiet bool, theme themes.Theme) string {
	return cellAccent(value, changed, quiet, theme.InfoColor)
}

// Resource utilization is persistent state, including in quiet mode. On a
// selected row, use the normal background behind the value so orange/red remain
// legible against the cyan selection; the surrounding row still shows selection.
func resourceAccent(value string, level ResourceLevel, selected bool, theme themes.Theme) string {
	var foreground lipgloss.Color
	switch level {
	case ResourceElevated:
		foreground = theme.WarningColor
	case ResourceHigh:
		foreground = theme.ErrorColor
	default:
		return value
	}
	style := lipgloss.NewStyle().Foreground(foreground)
	if selected {
		style = style.Background(theme.Background)
	}
	return style.Render(value)
}

func filterText(value uint32, change NodeChanges, width int) string {
	text := fmt.Sprintf("%d", value)
	if change.FiltersChanged {
		delta := fmt.Sprintf(" %+d", change.FilterDelta)
		if lipgloss.Width(text+delta) <= width {
			text += delta
		}
	}
	return fitCell(text, width)
}

func withChangeLabel(value, label string, width int) string {
	if label != "" && lipgloss.Width(value)+lipgloss.Width(label)+1 <= width {
		return value + " " + label
	}
	return TruncateString(value, width)
}

func activityMarker(active bool) string {
	if active {
		return "·"
	}
	return " "
}

func hasNodeAccent(change NodeChanges, quiet bool) bool {
	return !quiet && (change.StatusChanged || change.Label != "" || change.FiltersChanged)
}

// Table columns retain cue space even when no change is active. Optional columns
// disappear first on narrow terminals so identity, health and metrics survive.
func nodeTableWidths(width int, flat bool) []int {
	widths := []int{2, 15, 8, 20, 10, 6, 7, 10, 10, 12}
	if flat {
		widths[0], widths[2] = 8, 0
	}
	total := func() int {
		n, columns := 0, 0
		for _, w := range widths {
			if w > 0 {
				n += w
				columns++
			}
		}
		return n + max(0, columns-1)
	}
	for _, column := range []int{3, 4, 2, 8, 7} {
		if total() <= width {
			break
		}
		widths[column] = 0
	}
	if total() > width {
		widths[9] = 7
	}
	if total() > width {
		widths[1] = max(4, widths[1]-(total()-width))
	} else {
		// Give long identities and lifecycle labels room on wide terminals.
		widths[1] += min(17, width-total())
	}
	return widths
}

func nodeTableLine(widths []int, values ...string) string {
	cells := make([]string, 0, len(widths))
	for i, width := range widths {
		if width > 0 {
			cells = append(cells, fitCell(values[i], width))
		}
	}
	return strings.Join(cells, " ")
}

// Unavailable telemetry is distinct from counters whose known value is zero.
func hunterStatsUnavailable(hunter *types.HunterInfo) bool {
	return hunter.StatsUnavailable || hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported
}

// Use a compact lower bound without rounding upward at a display boundary.
func lowerBoundPacketCount(count uint64) string {
	if count < 1000 {
		return fmt.Sprintf("≥%d", count)
	}
	units := [...]string{"", "K", "M", "G", "T", "P", "E"}
	var tenths uint64
	scale := 0
	for count >= 1000 {
		tenths = count % 1000 / 100
		count /= 1000
		scale++
	}
	return fmt.Sprintf("≥%d.%d%s", count, tenths, units[scale])
}

func hunterMetricValues(hunter types.HunterInfo, change NodeChanges, filterWidth int) (cpu, memory, captured, forwarded, filters string, visibleChange NodeChanges) {
	visibleChange = change
	if hunterStatsUnavailable(&hunter) {
		visibleChange.CPU, visibleChange.Memory = ResourceNormal, ResourceNormal
		visibleChange.Activity, visibleChange.FiltersChanged = false, false
		visibleChange.CapturedChanged, visibleChange.ForwardedChanged = false, false
		return "-", "-", "-", "-", fitCell("-", filterWidth), visibleChange
	}
	memory = "-"
	if hunter.MemoryRSSAvailable || hunter.MemoryLimitState == management.MemoryLimitState_MEMORY_LIMIT_UNAVAILABLE && hunter.MemoryRSSBytes > 0 {
		memory = FormatPacketNumber(hunter.MemoryRSSBytes)
	}
	captured, forwarded = FormatPacketNumber(hunter.PacketsCaptured), FormatPacketNumber(hunter.PacketsForwarded)
	if hunter.CountersSaturated != nil && *hunter.CountersSaturated {
		captured, forwarded = lowerBoundPacketCount(hunter.PacketsCaptured), lowerBoundPacketCount(hunter.PacketsForwarded)
		visibleChange.Activity, visibleChange.CapturedChanged, visibleChange.ForwardedChanged = false, false, false
	}
	return FormatCPU(hunter.CPUPercent), memory, captured, forwarded, filterText(hunter.ActiveFilters, change, filterWidth), visibleChange
}

// Keep health recognizable during a highlight by moving its color to the
// background; all highlighted cells share the same light foreground.
func statusCell(text string, color lipgloss.Color, changed, quiet bool) string {
	style := lipgloss.NewStyle().Foreground(color)
	if changed && !quiet {
		style = style.Bold(true).Background(color).Foreground(themes.SolarizedBase3)
	}
	return style.Render(text)
}

// Inline cell styles end with an ANSI reset. Resume the row's base style after
// each reset so colored health and emphasized cells do not erase selection.
// The supplied style has only text attributes (no width, padding or borders).
func renderTableRow(text string, style lipgloss.Style) string {
	const reset = "\x1b[0m"
	prefix := strings.TrimSuffix(style.Render(""), reset)
	if prefix != "" {
		text = strings.ReplaceAll(text, reset, reset+prefix)
	}
	return style.Render(text)
}
