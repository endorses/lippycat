package pipeline

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCaptureBufferUsageRepresentability(t *testing.T) {
	for _, test := range []struct {
		name      string
		stats     BatchStats
		want      uint32
		available bool
	}{
		{"no capacity", BatchStats{}, 0, false},
		{"measured empty", BatchStats{CaptureBufferRegularCapacity: 3}, 0, true},
		{"all lanes", BatchStats{CaptureBufferRegularLen: 1, CaptureBufferRegularCapacity: 3, CaptureBufferSIPLen: 2, CaptureBufferSIPCapacity: 3, CaptureBufferOutputLen: 1, CaptureBufferOutputCapacity: 2}, 50, true},
		{"full width", BatchStats{CaptureBufferRegularLen: math.MaxUint64 - 1, CaptureBufferRegularCapacity: math.MaxUint64}, 99, true},
		{"full", BatchStats{CaptureBufferRegularLen: math.MaxUint64, CaptureBufferRegularCapacity: math.MaxUint64}, 100, true},
		{"inconsistent", BatchStats{CaptureBufferRegularLen: 2, CaptureBufferRegularCapacity: 1}, 0, false},
		{"capacity overflow", BatchStats{CaptureBufferRegularCapacity: math.MaxUint64, CaptureBufferSIPCapacity: 1}, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, available := test.stats.CaptureBufferUsage()
			require.Equal(t, test.want, got)
			require.Equal(t, test.available, available)
		})
	}
}
