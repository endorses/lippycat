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

func TestIPv4RejectionAggregationSaturatesWithoutMutatingOwners(t *testing.T) {
	first, second := NewIPv4Defragmenter(), NewIPv4Defragmenter()
	first.stats.RejectedFragments = math.MaxUint64 - 1
	first.stats.Rejections.Malformed = math.MaxUint64 - 1
	second.stats.RejectedFragments, second.stats.Rejections.Malformed = 1, 1
	states := []*IPv4Defragmenter{first, second}
	exact := sumIPv4Defrag(states)
	require.Equal(t, uint64(math.MaxUint64), exact.RejectedFragments)
	require.Equal(t, uint64(math.MaxUint64), exact.Rejections.Malformed)
	require.False(t, exact.Rejections.Saturated)
	second.stats.RejectedFragments, second.stats.Rejections.Malformed = 2, 2
	clamped := sumIPv4Defrag(states)
	require.Equal(t, uint64(math.MaxUint64), clamped.RejectedFragments)
	require.Equal(t, uint64(math.MaxUint64), clamped.Rejections.Malformed)
	require.True(t, clamped.Rejections.Saturated)
	require.False(t, first.Snapshot().Rejections.Saturated)
	require.Equal(t, uint64(math.MaxUint64-1), first.Snapshot().RejectedFragments)
	require.EqualValues(t, 2, second.Snapshot().RejectedFragments)
	// A source's sticky uncertainty also survives an otherwise exact sum.
	first.stats.RejectedFragments, first.stats.Rejections.Malformed = 0, 0
	first.stats.Rejections.Saturated = true
	require.True(t, sumIPv4Defrag(states).Rejections.Saturated)
}

func TestFragmentReasonsReachTelemetryOnceWithoutPacketLossInflation(t *testing.T) {
	first, second := NewIPv4Defragmenter(), NewIPv4Defragmenter()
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
	collector.ipv4Domains, collector.ipv6 = []*IPv4Defragmenter{first, second}, v6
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
