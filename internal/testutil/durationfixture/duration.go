// Package durationfixture provides boundary values for duration parser tests.
package durationfixture

import (
	"math"
	"strconv"
)

// Overflow returns a duration one nanosecond above the maximum time.Duration.
func Overflow() string {
	return strconv.FormatUint(uint64(math.MaxInt64)+1, 10) + "ns"
}
