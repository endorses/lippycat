package pcaptypes

import (
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLiveReadTimeoutTypedBoundsAndLegacyFallback(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	source := &liveInterface{}
	for _, ms := range []int{0, -1, 350} {
		viper.Set("pcap_timeout_ms", ms)
		got, err := source.readTimeout()
		require.NoError(t, err)
		expected := ms
		if expected <= 0 {
			expected = DefaultPcapReadTimeoutMS
		}
		require.Equal(t, time.Duration(expected)*time.Millisecond, got)
	}
	viper.Set("pcap_timeout_ms", MaxPcapReadTimeoutMS+1)
	_, err := source.readTimeout()
	require.ErrorContains(t, err, "pcap_timeout_ms")
	for _, ms := range []int{0, 1, MaxPcapReadTimeoutMS} {
		require.NoError(t, source.ConfigureReadTimeout(ms))
		got, err := source.readTimeout()
		require.NoError(t, err)
		expected := ms
		if expected == 0 {
			expected = DefaultPcapReadTimeoutMS
		}
		require.Equal(t, time.Duration(expected)*time.Millisecond, got, "typed request ignores invalid ambient configuration")
	}
	for _, ms := range []int{-1, MaxPcapReadTimeoutMS + 1} {
		require.Error(t, source.ConfigureReadTimeout(ms))
		got, err := source.readTimeout()
		require.NoError(t, err)
		require.Equal(t, time.Duration(MaxPcapReadTimeoutMS)*time.Millisecond, got, "rejected request preserves last valid setting")
	}
}
