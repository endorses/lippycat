package pcaptypes

import (
	"math"
	"strconv"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLiveKernelBufferOwnsCheckedRequest(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	viper.Set("pcap_buffer_size", 8192)
	source := &liveInterface{}
	require.Equal(t, 8192, source.kernelBufferSize())
	for _, tc := range []struct{ requested, effective int }{
		{-1, DefaultPcapBufferSize}, {0, DefaultPcapBufferSize}, {32768, 32768}, {math.MaxInt32, math.MaxInt32},
	} {
		require.NoError(t, source.ConfigureKernelBuffer(tc.requested))
		require.Equal(t, tc.effective, source.kernelBufferSize())
	}
	if strconv.IntSize == 64 {
		over := int64(math.MaxInt32) + 1
		require.ErrorContains(t, source.ConfigureKernelBuffer(int(over)), "signed 32-bit")
		require.Equal(t, math.MaxInt32, source.kernelBufferSize())
	}
}
