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
type PacketCounterCoverage struct {
	Reported, Total     int
	Saturated, Overflow bool
}

func (c *PacketCounterCoverage) observe(h HunterInfo) bool {
	c.Total++
	if h.StatsUnavailable || h.SourceStatsReported != nil && !*h.SourceStatsReported {
		return false
	}
	c.Reported++
	c.Saturated = c.Saturated || h.CountersSaturated != nil && *h.CountersSaturated
	return true
}

func (c *PacketCounterCoverage) add(total *uint64, value uint64) {
	sum, ok := checkedDiagnosticSum(*total, value)
	*total = sum
	c.Overflow = c.Overflow || !ok
}

func (c PacketCounterCoverage) exact() bool {
	return c.Reported > 0 && c.Reported == c.Total && !c.Saturated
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
