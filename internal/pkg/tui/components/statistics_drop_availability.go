//go:build tui || all

package components

import (
	"fmt"
	"math"
	"math/bits"
	"strconv"
)

// PacketCounterCoverage qualifies the current source snapshots represented by
// a processor or fleet total. Saturation belongs to contributing sources only.
// Overflow covers all aggregated packet totals. The separate flags identify the
// sums that exceeded uint64 during aggregation.
type PacketCounterCoverage struct {
	Reported, Total                                      int
	Saturated, Overflow                                  bool
	CapturedOverflow, ForwardedOverflow, DroppedOverflow bool
}

func (c *PacketCounterCoverage) observe(source packetSourceSnapshot) bool {
	c.Total++
	if source.index < 0 {
		return false
	}
	c.Reported++
	c.Saturated = c.Saturated || source.saturated
	return true
}

func hasPacketSourceStats(h *HunterInfo) bool {
	return !h.StatsUnavailable && (h.SourceStatsReported == nil || *h.SourceStatsReported)
}

type packetSourceSnapshot struct {
	index     int
	saturated bool
}

// packetSourceSnapshots keeps one input row per named source in an aggregate.
// A missing name leaves the row unqualified for detection of repeat reports.
func packetSourceSnapshots(hunters []HunterInfo) []packetSourceSnapshot {
	groups := make(map[string][]int)
	result := make([]packetSourceSnapshot, 0, len(hunters))
	for i := range hunters {
		hunter := &hunters[i]
		if hunter.ID == "" {
			result = append(result, selectPacketSourceSnapshot(hunters, []int{i}))
			continue
		}
		groups[hunter.ID] = append(groups[hunter.ID], i)
	}
	for _, indices := range groups {
		result = append(result, selectPacketSourceSnapshot(hunters, indices))
	}
	return result
}

// Compare cumulative fields consumed together in Statistics. Require an actual
// report that supplies all maxima so the packet ratio uses one observation.
func packetSourceCounters(h *HunterInfo) [7]uint64 {
	return [7]uint64{
		h.PacketsCaptured, h.PacketsForwarded, h.PacketsDropped,
		h.CaptureBufferRegularDrops, h.CaptureBufferSIPDrops, h.CaptureBufferSIPDemotions, h.BatchChannelDrops,
	}
}

func selectPacketSourceSnapshot(hunters []HunterInfo, indices []int) packetSourceSnapshot {
	result := packetSourceSnapshot{index: -1}
	var maxima [7]uint64
	var epoch string
	var reported bool
	for _, i := range indices {
		hunter := &hunters[i]
		if !hasPacketSourceStats(hunter) {
			continue
		}
		if reported && (epoch == "" || epoch != hunter.CounterEpoch) {
			return result
		}
		epoch, reported = hunter.CounterEpoch, true
		for k, value := range packetSourceCounters(hunter) {
			maxima[k] = max(maxima[k], value)
		}
		result.saturated = result.saturated || hunter.CountersSaturated != nil && *hunter.CountersSaturated
	}
	for _, i := range indices {
		hunter := &hunters[i]
		if !hasPacketSourceStats(hunter) || packetSourceCounters(hunter) != maxima {
			continue
		}
		if result.index < 0 || hunter.ProcessorAddr < hunters[result.index].ProcessorAddr {
			result.index = i
		}
	}
	return result
}

type packetDropCount struct {
	count    uint64
	overflow bool
}

func (c *packetDropCount) add(value uint64) {
	sum, ok := checkedDiagnosticSum(c.count, value)
	c.count = sum
	c.overflow = c.overflow || !ok
}

func (c *PacketCounterCoverage) add(total *uint64, value uint64, fieldOverflow *bool) {
	sum, ok := checkedDiagnosticSum(*total, value)
	*total = sum
	if !ok {
		*fieldOverflow = true
		c.Overflow = true
	}
}

func (c PacketCounterCoverage) exact() bool {
	return c.Reported > 0 && c.Reported == c.Total && !c.Saturated
}

func (c PacketCounterCoverage) exactCaptured() bool {
	return c.exact() && !c.CapturedOverflow
}

func (c PacketCounterCoverage) format(value uint64, overflow bool) string {
	if overflow {
		return diagnosticPacketCount(value, false)
	}
	if c.Reported == 0 {
		return "unavailable"
	}
	count := diagnosticPacketCount(value, true)
	if c.Saturated {
		count += " (lower bound)"
	}
	if c.Reported < c.Total {
		count += fmt.Sprintf(" (partial; %d/%d sources reported)", c.Reported, c.Total)
	}
	return count
}

// Keep compatible numeric getters without claiming a wrapped aggregate is a
// usable denominator. This does not implement saturating producer counters.
func checkedDiagnosticSum(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

func diagnosticDropHealth(ratio float64, available bool) HealthLevel {
	if !available {
		return HealthUnknown
	}
	return HealthFromRatio(ratio/100, 0.01, 0.05, true)
}

func diagnosticPacketCount(value uint64, available bool) string {
	if !available {
		return "unavailable (aggregate overflow)"
	}
	if value > math.MaxInt64 {
		return strconv.FormatUint(value, 10)
	}
	return formatNumber64(int64(value))
}

// Preserve unsigned byte samples; an unrepresentable sum is not a memory reading.
func diagnosticMemoryBytes(value uint64, available bool) string {
	if !available {
		return "unavailable (aggregate overflow)"
	}
	if value > math.MaxInt64 {
		return strconv.FormatUint(value, 10) + " B"
	}
	return formatBytes(int64(value))
}
