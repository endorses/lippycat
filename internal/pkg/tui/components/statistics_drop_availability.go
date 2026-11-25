//go:build tui || all

package components

import (
	"math"
	"math/bits"
	"strconv"
)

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
