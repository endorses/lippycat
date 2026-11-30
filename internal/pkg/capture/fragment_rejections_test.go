package capture

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFragmentRejectionSaturationAtOwnedAdmission(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		d := NewIPv4Defragmenter()
		d.stats.RejectedFragments = math.MaxUint64 - 1
		d.stats.Rejections.Malformed = math.MaxUint64 - 1
		for i := range 2 {
			_, err := d.DefragIPv4(securityFragment(0, true, "bad"))
			require.Error(t, err)
			s := d.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), s.RejectedFragments)
			require.Equal(t, uint64(math.MaxUint64), s.Rejections.Malformed)
			require.Equal(t, i == 1, s.Rejections.Saturated)
		}
		_, err := d.DefragIPv4(securityFragment(0, true, "ABCDEFGH"))
		require.NoError(t, err)
		require.True(t, d.Snapshot().Rejections.Saturated)
	})
	t.Run("IPv6", func(t *testing.T) {
		d := NewIPv6Defragmenter()
		defer d.Close()
		d.stats.RejectedFragments, d.pool.stats.RejectedFragments = math.MaxUint64-1, math.MaxUint64-1
		d.stats.Rejections.Malformed, d.pool.stats.Rejections.Malformed = math.MaxUint64-1, math.MaxUint64-1
		for i := range 2 {
			_, err := d.DefragIPv6(nil, nil)
			require.Error(t, err)
			for _, s := range []IPv6DefragSnapshot{d.Snapshot(), d.AggregateSnapshot()} {
				require.Equal(t, uint64(math.MaxUint64), s.RejectedFragments)
				require.Equal(t, uint64(math.MaxUint64), s.Rejections.Malformed)
				require.Equal(t, i == 1, s.Rejections.Saturated)
			}
		}
	})
}

func TestIPv4AggregateRejectionsSaturateAcrossScopes(t *testing.T) {
	first := NewIPv4Defragmenter()
	defer first.Close()
	second := first.NewScope()
	defer second.Close()
	first.mu.Lock()
	first.stats.RejectedFragments, first.stats.Rejections.Malformed = math.MaxUint64-1, math.MaxUint64-1
	first.total = first.stats
	first.mu.Unlock()
	for i := range 2 {
		_, err := second.DefragIPv4(securityFragment(0, true, "bad"))
		require.Error(t, err)
		total := first.AggregateSnapshot()
		require.Equal(t, uint64(math.MaxUint64), total.RejectedFragments)
		require.Equal(t, total.RejectedFragments, total.Rejections.Malformed)
		require.Equal(t, i == 1, total.Rejections.Saturated)
		require.Equal(t, uint64(i+1), second.Snapshot().RejectedFragments)
		require.False(t, second.Snapshot().Rejections.Saturated)
	}
	require.Equal(t, uint64(math.MaxUint64-1), first.Snapshot().RejectedFragments)
	second.Close()
	require.True(t, first.AggregateSnapshot().Rejections.Saturated)
}

func TestFragmentReasonsReachTelemetryOnceWithoutPacketLossInflation(t *testing.T) {
	first := NewIPv4Defragmenter()
	defer first.Close()
	second := first.NewScope()
	defer second.Close()
	for _, d := range []*IPv4Defragmenter{first, second} {
		_, err := d.DefragIPv4(securityFragment(0, true, "bad"))
		require.Error(t, err)
	}
	v6 := NewIPv6Defragmenter()
	defer v6.Close()
	sibling := v6.NewScope()
	defer sibling.Close()
	for _, d := range []*IPv6Defragmenter{v6, sibling} {
		_, err := d.DefragIPv6WithTimestamp(nil, nil, time.Unix(100, 0))
		require.Error(t, err)
	}
	var published []Telemetry
	collector := newTelemetryCollector(func(s Telemetry) { published = append(published, s) })
	collector.ipv4, collector.ipv6 = first, v6
	collector.report("eth0", 4, 0, 0, nil)
	s := collector.report("eth1", 5, 0, 0, nil)
	require.EqualValues(t, 2, s.IPv4Defrag.RejectedFragments)
	require.EqualValues(t, 2, s.IPv4Defrag.Rejections.Malformed)
	require.EqualValues(t, 2, s.IPv6Defrag.RejectedFragments)
	require.EqualValues(t, 2, s.IPv6Defrag.Rejections.Malformed)
	require.Equal(t, published[0].IPv4Defrag, published[1].IPv4Defrag)
	require.Equal(t, published[0].IPv6Defrag, published[1].IPv6Defrag)
	require.EqualValues(t, 9, s.PacketsReceived)
	require.Zero(t, s.KernelDrops)
	require.Zero(t, s.InterfaceDrops)
	require.Zero(t, s.PacketBufferDrops)
	s.IPv4Defrag.Rejections.Malformed = 99
	s.IPv6Defrag.Rejections.Malformed = 99
	next := collector.report("eth0", 4, 0, 0, nil)
	require.EqualValues(t, 2, next.IPv4Defrag.Rejections.Malformed)
	require.EqualValues(t, 2, next.IPv6Defrag.Rejections.Malformed)
}
