package capture

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestIPv6PrimaryRejectionReasons(t *testing.T) {
	for _, test := range []struct {
		name     string
		limits   [4]int
		seed     []*layers.IPv6Fragment
		fragment *layers.IPv6Fragment
		want     FragmentRejectionCounts
		error    string
		poison   bool
	}{
		{"malformed alignment", [4]int{2, 4, 64, 4}, nil, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("badsize")), FragmentRejectionCounts{Malformed: 1}, "defrag6: empty or non-aligned IPv6 fragment payload", false},
		{"overlap before full quotas", [4]int{1, 1, 8, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("XBCDEFGH")), FragmentRejectionCounts{OverlapConflict: 1}, "defrag6: overlapping IPv6 fragments", true},
		{"header before full quotas", [4]int{1, 1, 8, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolTCP, 0, true, 42, []byte("ABCDEFGH")), FragmentRejectionCounts{HeaderConflict: 1}, "defrag6: conflicting first-fragment headers", true},
		{"retained terminal bounds", [4]int{1, 2, 64, 2}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 2, false, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("IJKLMNOPQRSTUVWX")), FragmentRejectionCounts{TerminalConflict: 1}, "defrag6: conflicting final bounds", true},
		{"incoming terminal bounds", [4]int{1, 2, 64, 2}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 2, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("IJKLMNOP")), FragmentRejectionCounts{TerminalConflict: 1}, "defrag6: conflicting final bounds", true},
		{"datagram limit wins quota tie", [4]int{1, 1, 8, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 0, true, 43, []byte("IJKLMNOP")), FragmentRejectionCounts{DatagramLimit: 1}, "defrag6: reassembly capacity exhausted", false},
		{"fragment limit wins payload and per-datagram tie", [4]int{1, 1, 8, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("IJKLMNOP")), FragmentRejectionCounts{FragmentLimit: 1}, "defrag6: reassembly capacity exhausted", false},
		{"payload limit wins per-datagram tie", [4]int{1, 3, 8, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("IJKLMNOP")), FragmentRejectionCounts{PayloadLimit: 1}, "defrag6: reassembly capacity exhausted", false},
		{"per-datagram fragment limit", [4]int{1, 3, 64, 1}, []*layers.IPv6Fragment{mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))}, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("IJKLMNOP")), FragmentRejectionCounts{DatagramFragmentLimit: 1}, "defrag6: reassembly capacity exhausted", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner := boundedV6(t, test.limits[0], test.limits[1], test.limits[2], test.limits[3])
			ip := mkV6("2001:db8::1", "2001:db8::2")
			at := time.Unix(100, 0)
			for _, fragment := range test.seed {
				out, err := owner.DefragIPv6WithTimestamp(ip, fragment, at)
				require.NoError(t, err)
				require.Nil(t, out)
			}
			before := owner.Snapshot()
			out, err := owner.DefragIPv6WithTimestamp(ip, test.fragment, at)
			require.EqualError(t, err, test.error)
			require.Nil(t, out)
			after := owner.Snapshot()
			require.Equal(t, before.ObservedFragments+1, after.ObservedFragments)
			require.Equal(t, before.RejectedFragments+1, after.RejectedFragments)
			require.Equal(t, test.want, after.Rejections, "one primary reason for this rejected attempt")
			require.Equal(t, after, owner.AggregateSnapshot(), "owner and shared pool each count the attempt once")
			require.Equal(t, before.RetainedDatagrams, after.RetainedDatagrams)
			if test.poison {
				require.Equal(t, 1, after.PoisonedDatagrams)
				require.Zero(t, after.InFlightPayloadBytes)
				require.Zero(t, after.InFlightFragments)
			} else {
				require.Equal(t, before.InFlightPayloadBytes, after.InFlightPayloadBytes)
				require.Equal(t, before.InFlightFragments, after.InFlightFragments)
			}
			owner.Close()
			require.Zero(t, owner.AggregateSnapshot().RetainedDatagrams)
			require.Zero(t, owner.AggregateSnapshot().InFlightPayloadBytes)
			require.Zero(t, owner.AggregateSnapshot().InFlightFragments)
			require.Equal(t, test.want, owner.Snapshot().Rejections, "release does not reset diagnostics")
		})
	}
}

func TestIPv6MalformedRejectionSitesAndExtensionBounds(t *testing.T) {
	for _, invalid := range []struct {
		name string
		ip   *layers.IPv6
		frag *layers.IPv6Fragment
	}{
		{"nil IP", nil, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))},
		{"nil fragment", mkV6("2001:db8::1", "2001:db8::2"), nil},
		{"framing", &layers.IPv6{Version: 4}, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))},
		{"offset", mkV6("2001:db8::1", "2001:db8::2"), mkV6Frag(layers.IPProtocolUDP, IPv6MaximumFragmentOffset+1, false, 42, []byte("x"))},
		{"payload end", mkV6("2001:db8::1", "2001:db8::2"), mkV6Frag(layers.IPProtocolUDP, IPv6MaximumFragmentOffset, false, 42, []byte("ABCDEFGH"))},
		{"empty", mkV6("2001:db8::1", "2001:db8::2"), mkV6Frag(layers.IPProtocolUDP, 1, true, 42, nil)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			owner := boundedV6(t, 1, 2, 64, 2)
			out, err := owner.DefragIPv6WithTimestamp(invalid.ip, invalid.frag, time.Unix(100, 0))
			require.Error(t, err)
			require.Nil(t, out)
			require.Equal(t, uint64(1), owner.Snapshot().RejectedFragments)
			require.Equal(t, FragmentRejectionCounts{Malformed: 1}, owner.Snapshot().Rejections)
			require.Equal(t, owner.Snapshot(), owner.AggregateSnapshot())
			require.Zero(t, owner.Snapshot().RetainedDatagrams)
		})
	}
	frames := udpFragmentFrames(t, true, 5060, bytes.Repeat([]byte{'x'}, 48))
	decode := func(raw []byte) (*layers.IPv6, *layers.IPv6Fragment) {
		packet := gopacket.NewPacket(raw, layers.LayerTypeIPv6, gopacket.Default)
		ip, ok := packet.NetworkLayer().(*layers.IPv6)
		require.True(t, ok)
		fragment, ok := packet.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment)
		require.True(t, ok)
		return ip, fragment
	}
	t.Run("retained extension prefix exceeds wire payload bound", func(t *testing.T) {
		owner := boundedV6(t, 1, 3, 128, 3)
		at := time.Unix(100, 0)
		ip, fragment := decode(withV6HopByHop(frames[0]))
		_, err := owner.DefragIPv6WithTimestamp(mkV6("2001:db8::1", "2001:db8::2"), mkV6Frag(layers.IPProtocolUDP, 8189, true, 42, []byte("ABCDEFGHIJKLMNOP")), at)
		require.NoError(t, err)
		out, err := owner.DefragIPv6WithTimestamp(ip, fragment, at)
		require.EqualError(t, err, "defrag6: reassembled IPv6 payload exceeds maximum length")
		require.Nil(t, out)
		require.Equal(t, FragmentRejectionCounts{Malformed: 1}, owner.Snapshot().Rejections)
		require.Zero(t, owner.Snapshot().InFlightPayloadBytes)
		require.Equal(t, 1, owner.Snapshot().PoisonedDatagrams)
	})
	t.Run("conflicting extension prefix", func(t *testing.T) {
		owner := boundedV6(t, 1, 3, 128, 3)
		at := time.Unix(100, 0)
		original := withV6HopByHop(frames[0])
		ip, fragment := decode(original)
		_, err := owner.DefragIPv6WithTimestamp(ip, fragment, at)
		require.NoError(t, err)
		changed := append([]byte(nil), original...)
		changed[42] = 1 // Replace two Pad1 options with a valid zero-length PadN.
		ip, fragment = decode(changed)
		out, err := owner.DefragIPv6WithTimestamp(ip, fragment, at)
		require.EqualError(t, err, "defrag6: conflicting first-fragment headers")
		require.Nil(t, out)
		require.Equal(t, FragmentRejectionCounts{HeaderConflict: 1}, owner.Snapshot().Rejections)
		require.Zero(t, owner.Snapshot().InFlightPayloadBytes)
	})
}

func TestIPv6RejectionPoisonExpiryDuplicatesAndAtomicBypass(t *testing.T) {
	owner := boundedV6(t, 1, 1, 8, 1)
	ip, at := mkV6("2001:db8::1", "2001:db8::2"), time.Unix(100, 0)
	first := mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH"))
	_, err := owner.DefragIPv6WithTimestamp(ip, first, at)
	require.NoError(t, err)
	before := owner.Snapshot()
	out, err := owner.DefragIPv6WithTimestamp(ip, first, at.Add(500*time.Millisecond))
	require.NoError(t, err)
	require.Nil(t, out)
	require.Equal(t, before.Rejections, owner.Snapshot().Rejections)
	require.Equal(t, before.InFlightPayloadBytes, owner.Snapshot().InFlightPayloadBytes)
	out, err = owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolTCP, 0, false, 42, bytes.Repeat([]byte{'x'}, 64)), at.Add(600*time.Millisecond))
	require.NoError(t, err)
	require.Len(t, out.Payload, 64)
	require.Equal(t, before.Rejections, owner.Snapshot().Rejections)
	require.Equal(t, before.InFlightPayloadBytes, owner.Snapshot().InFlightPayloadBytes)
	_, err = owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, false, 42, make([]byte, IPv6MaximumPayloadSize-7)), at.Add(700*time.Millisecond))
	require.Error(t, err)
	require.Equal(t, FragmentRejectionCounts{Malformed: 1}, owner.Snapshot().Rejections)
	require.Zero(t, owner.Snapshot().PoisonedDatagrams, "malformed atomic input cannot invalidate the unrelated non-atomic owner")
	require.Equal(t, 8, owner.Snapshot().InFlightPayloadBytes)
	_, err = owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("XBCDEFGH")), at.Add(800*time.Millisecond))
	require.Error(t, err)
	require.Equal(t, FragmentRejectionCounts{Malformed: 1, OverlapConflict: 1}, owner.Snapshot().Rejections)
	require.Zero(t, owner.Snapshot().InFlightPayloadBytes)
	out, err = owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolTCP, 0, false, 42, []byte("atomic")), at.Add(900*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, []byte("atomic"), out.Payload)
	_, err = owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 42, []byte("tail")), at.Add(time.Second-time.Nanosecond))
	require.EqualError(t, err, "defrag6: datagram invalidated until expiry")
	want := FragmentRejectionCounts{Malformed: 1, OverlapConflict: 1, Invalidated: 1}
	require.Equal(t, want, owner.Snapshot().Rejections)
	require.Equal(t, uint64(3), owner.Snapshot().RejectedFragments)
	owner.AdvanceTime(at.Add(time.Second))
	require.Zero(t, owner.Snapshot().RetainedDatagrams, "duplicates, conflicts, atomic and invalidated attempts cannot refresh the barrier")
	require.Equal(t, uint64(1), owner.Snapshot().ExpiredDatagrams)
	require.Equal(t, want, owner.Snapshot().Rejections)
	_, err = owner.DefragIPv6WithTimestamp(ip, first, at)
	require.NoError(t, err, "expiry releases capacity even when physical time goes backwards")
	owner.Close()
	require.Zero(t, owner.Snapshot().InFlightPayloadBytes)
	closed := owner.Snapshot()
	out, err = owner.DefragIPv6WithTimestamp(nil, nil, at.Add(time.Hour))
	require.EqualError(t, err, "defrag6: scope is closed")
	require.Nil(t, out)
	require.Equal(t, closed, owner.Snapshot(), "closed API refusal is not an observed/rejected fragment attempt")
}

func TestIPv6RejectionSnapshotsIsolateOwnersAndRemainObservational(t *testing.T) {
	owner := boundedV6(t, 2, 4, 64, 2)
	other := owner.NewScope()
	t.Cleanup(other.Close)
	ip, at := mkV6("2001:db8::1", "2001:db8::2"), time.Unix(100, 0)
	for _, scope := range []*IPv6Defragmenter{owner, other} {
		_, err := scope.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("ABCDEFGH")), at)
		require.NoError(t, err)
	}
	_, err := owner.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 42, []byte("XBCDEFGH")), at)
	require.Error(t, err)
	_, err = other.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, true, 42, []byte("badsize")), at)
	require.Error(t, err)
	require.Equal(t, FragmentRejectionCounts{OverlapConflict: 1}, owner.Snapshot().Rejections)
	require.Equal(t, FragmentRejectionCounts{Malformed: 1}, other.Snapshot().Rejections)
	aggregate := owner.AggregateSnapshot()
	require.Equal(t, uint64(2), aggregate.RejectedFragments)
	require.Equal(t, FragmentRejectionCounts{Malformed: 1, OverlapConflict: 1}, aggregate.Rejections)
	require.Equal(t, aggregate, other.AggregateSnapshot())
	copy := owner.Snapshot()
	copy.Rejections.OverlapConflict = 99
	copy.Rejections.Saturated = true
	aggregate.Rejections.Malformed = 99
	require.Equal(t, FragmentRejectionCounts{OverlapConflict: 1}, owner.Snapshot().Rejections)
	require.Equal(t, FragmentRejectionCounts{Malformed: 1, OverlapConflict: 1}, other.AggregateSnapshot().Rejections)
	before := owner.AggregateSnapshot()
	for range 3 {
		require.Equal(t, before, owner.AggregateSnapshot())
	}
	other.AdvanceTime(at.Add(time.Second))
	require.Zero(t, owner.AggregateSnapshot().RetainedDatagrams)
	require.Zero(t, owner.AggregateSnapshot().InFlightPayloadBytes)
	require.Equal(t, before.Rejections, owner.AggregateSnapshot().Rejections)
}
