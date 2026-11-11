package reassembly

import "math"

// PagePayloadBytes separates active fixed-capacity payload from the descriptor
// included by PageRetentionBytes, for owners with independent metadata limits.
func PagePayloadBytes(count int) int {
	if count < 0 || count > math.MaxInt/pageBytes {
		return -1
	}
	return count * pageBytes
}
