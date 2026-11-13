package capture

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestIPv6FragmentNamespacesCannotCompleteEachOther(t *testing.T) {
	d := boundedV6(t, 4, 8, 128, 4)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	at := time.Unix(100, 0)
	backing := strings.Repeat("unrelated", 1024) + "left"
	left := backing[len(backing)-4:]
	out, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 7, []byte("AAAAAAAA")), at, left)
	require.NoError(t, err)
	require.Nil(t, out)
	for key := range d.ipFlows {
		require.True(t, unsafe.StringData(key.namespace) != unsafe.StringData(left), "retained namespace detaches caller backing")
	}
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 7, []byte("bbbb")), at, "right")
	require.NoError(t, err)
	require.Nil(t, out)
	require.Equal(t, 2, d.Snapshot().RetainedDatagrams)
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 7, []byte("aaaa")), at, left)
	require.NoError(t, err)
	require.Equal(t, []byte("AAAAAAAAaaaa"), out.Payload)
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 7, []byte("BBBBBBBB")), at, "right")
	require.NoError(t, err)
	require.Equal(t, []byte("BBBBBBBBbbbb"), out.Payload)
	require.Zero(t, d.AggregateSnapshot().RetainedDatagrams)
	require.Zero(t, d.AggregateSnapshot().InFlightPayloadBytes)
	// The compatibility API shares precisely the empty namespace.
	_, err = d.DefragIPv6WithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 8, []byte("legacy!!")), at)
	require.NoError(t, err)
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 8, []byte("tail")), at, "")
	require.NoError(t, err)
	require.Equal(t, []byte("legacy!!tail"), out.Payload)
}

func TestIPv6FragmentNamespacePoisonAndAtomicDoNotSupersedeSibling(t *testing.T) {
	d := boundedV6(t, 3, 6, 64, 3)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	at := time.Unix(100, 0)
	for _, namespace := range []string{"poisoned", "healthy"} {
		_, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 7, []byte("12345678")), at, namespace)
		require.NoError(t, err)
	}
	_, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 7, []byte("XXXXXXXX")), at, "poisoned")
	require.Error(t, err)
	require.Equal(t, 1, d.Snapshot().PoisonedDatagrams)
	before := d.Snapshot()
	out, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolTCP, 0, false, 7, []byte("atomic")), at, "healthy")
	require.NoError(t, err)
	require.Equal(t, []byte("atomic"), out.Payload)
	require.Equal(t, before.RetainedDatagrams, d.Snapshot().RetainedDatagrams)
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 7, []byte("tail")), at, "healthy")
	require.NoError(t, err)
	require.Equal(t, []byte("12345678tail"), out.Payload)
	_, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 7, []byte("tail")), at, "poisoned")
	require.Error(t, err)
	d.AdvanceTime(at.Add(time.Second))
	require.Zero(t, d.Snapshot().RetainedDatagrams)
	require.Zero(t, d.Snapshot().PoisonedDatagrams)
}

func TestIPv6FragmentNamespacesShareAdmissionAndRelease(t *testing.T) {
	for _, axis := range []string{"datagrams", "fragments", "payload"} {
		t.Run(axis, func(t *testing.T) {
			slots, fragments, payload := 2, 4, 64
			switch axis {
			case "datagrams":
				slots = 1
			case "fragments":
				fragments = 2
			case "payload":
				payload = 12
			}
			d := boundedV6(t, slots, fragments, payload, min(2, fragments))
			ip := mkV6("2001:db8::1", "2001:db8::2")
			at := time.Unix(100, 0)
			_, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 1, bytes.Repeat([]byte{'A'}, 8)), at, "left")
			require.NoError(t, err)
			if axis == "fragments" {
				_, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 1, bytes.Repeat([]byte{'B'}, 8)), at, "right")
				require.NoError(t, err)
			}
			before := d.AggregateSnapshot()
			var out *layers.IPv6
			if axis == "fragments" {
				out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 1, []byte("tail")), at, "left")
			} else {
				out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 1, bytes.Repeat([]byte{'B'}, 8)), at, "right")
			}
			require.Error(t, err)
			require.Nil(t, out)
			after := d.AggregateSnapshot()
			require.Equal(t, before.RetainedDatagrams, after.RetainedDatagrams)
			require.Equal(t, before.InFlightPayloadBytes, after.InFlightPayloadBytes)
			require.Equal(t, before.InFlightFragments, after.InFlightFragments)
			if axis != "fragments" {
				out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 1, []byte("tail")), at, "left")
				require.NoError(t, err)
				require.Equal(t, []byte("AAAAAAAAtail"), out.Payload)
			}
			d.Close()
			d.Close()
			require.Zero(t, d.AggregateSnapshot().RetainedDatagrams)
			require.Zero(t, d.AggregateSnapshot().InFlightPayloadBytes)
			require.Zero(t, d.AggregateSnapshot().InFlightFragments)
			_, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 1, []byte("12345678")), at, "new")
			require.Error(t, err)
		})
	}
}

func TestIPv6FragmentNamespacesUseSharedInclusiveClock(t *testing.T) {
	d := boundedV6(t, 3, 6, 64, 3)
	ip := mkV6("2001:db8::1", "2001:db8::2")
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, namespace := range []string{"earlier", "later"} {
		_, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 0, true, 1, []byte("12345678")), at.Add(time.Duration(i)*500*time.Millisecond), namespace)
		require.NoError(t, err)
	}
	d.AdvanceTime(at.Add(time.Second))
	require.Equal(t, 1, d.Snapshot().RetainedDatagrams)
	out, err := d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 1, []byte("tail")), at.Add(time.Second), "earlier")
	require.NoError(t, err)
	require.Nil(t, out, "expired earlier namespace cannot borrow later first fragment")
	out, err = d.DefragIPv6ScopedWithTimestamp(ip, mkV6Frag(layers.IPProtocolUDP, 1, false, 1, []byte("tail")), at.Add(time.Second), "later")
	require.NoError(t, err)
	require.Equal(t, []byte("12345678tail"), out.Payload)
	d.Close()
	require.Zero(t, d.AggregateSnapshot().RetainedDatagrams)
}
