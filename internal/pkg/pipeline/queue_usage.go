package pipeline

import "math/bits"

// CaptureBufferUsage computes the aggregate sampled queue occupancy percentage.
// False means the gauges cannot represent a consistent, positive-capacity sample;
// it does not determine whether a producer actually sampled a queue owner.
func (s BatchStats) CaptureBufferUsage() (uint32, bool) {
	var length, capacity uint64
	for _, queue := range [][2]uint64{
		{s.CaptureBufferRegularLen, s.CaptureBufferRegularCapacity},
		{s.CaptureBufferSIPLen, s.CaptureBufferSIPCapacity},
		{s.CaptureBufferOutputLen, s.CaptureBufferOutputCapacity},
	} {
		if queue[0] > queue[1] {
			return 0, false
		}
		var carry uint64
		length, carry = bits.Add64(length, queue[0], 0)
		if carry != 0 {
			return 0, false
		}
		capacity, carry = bits.Add64(capacity, queue[1], 0)
		if carry != 0 {
			return 0, false
		}
	}
	if capacity == 0 {
		return 0, false
	}
	high, low := bits.Mul64(length, 100)
	percentage, _ := bits.Div64(high, low, capacity)
	return uint32(percentage), true // length <= capacity, so percentage <= 100.
}
