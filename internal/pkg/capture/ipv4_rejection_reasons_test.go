package capture

import (
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestIPv4PrimaryRejectionReasons(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  IPv4DefragConfig
		initial []*layers.IPv4
		next    *layers.IPv4
		reason  fragmentRejectionReason
	}{
		{name: "malformed", next: securityFragment(0, true, "short"), reason: fragmentMalformed},
		{name: "overlap before full quota", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 1, MaxFragmentsPerDatagram: 1, MaxPayloadBytes: 16}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGHIJKLMNOP")}, next: securityFragment(0, true, "XBCDEFGHIJKLMNOP"), reason: fragmentOverlapConflict},
		{name: "terminal before full quota", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 1, MaxFragmentsPerDatagram: 1, MaxPayloadBytes: 16}, initial: []*layers.IPv4{securityFragment(16, false, "QRST")}, next: securityFragment(24, false, "YZ"), reason: fragmentTerminalConflict},
		{name: "datagram wins global tie", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 1, MaxFragmentsPerDatagram: 1, MaxPayloadBytes: 8}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH")}, next: otherIPv4RejectionFragment(), reason: fragmentDatagramLimit},
		{name: "per datagram wins fragment payload tie", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 1, MaxFragmentsPerDatagram: 1, MaxPayloadBytes: 8}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH")}, next: securityFragment(8, false, "I"), reason: fragmentDatagramFragmentLimit},
		{name: "fragment wins payload tie", config: IPv4DefragConfig{MaxDatagrams: 2, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 16}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH"), otherIPv4RejectionFragment()}, next: securityFragment(8, false, "I"), reason: fragmentFragmentLimit},
		{name: "shared payload", config: IPv4DefragConfig{MaxDatagrams: 2, MaxFragments: 3, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 16}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH"), otherIPv4RejectionFragment()}, next: securityFragment(8, false, "I"), reason: fragmentPayloadLimit},
		{name: "protected payload", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 8}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH")}, next: securityFragment(8, false, "I"), reason: fragmentPayloadLimit},
		{name: "single payload before datagram limit", config: IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 8}, initial: []*layers.IPv4{securityFragment(0, true, "ABCDEFGH")}, next: securityFragment(16, true, "ABCDEFGHIJKLMNOP"), reason: fragmentPayloadLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := NewIPv4DefragmenterWithConfig(tc.config)
			require.NoError(t, err)
			at := time.Unix(100, 0)
			for _, p := range tc.initial {
				_, err = d.DefragIPv4WithTimestamp(p, at)
				require.NoError(t, err)
			}
			before := d.Snapshot()
			_, err = d.DefragIPv4WithTimestamp(tc.next, at)
			require.Error(t, err)
			after := d.Snapshot()
			require.Equal(t, before.ObservedFragments+1, after.ObservedFragments)
			require.Equal(t, before.RejectedFragments+1, after.RejectedFragments)
			var expected FragmentRejectionCounts
			var total uint64
			recordFragmentRejection(&total, &expected, tc.reason)
			require.Equal(t, expected, after.Rejections)
			require.Zero(t, after.CapacityEvictions)
			if tc.reason == fragmentOverlapConflict || tc.reason == fragmentTerminalConflict {
				require.Zero(t, after.InFlightFragments)
				require.Zero(t, after.InFlightPayloadBytes)
			}
		})
	}
}

func otherIPv4RejectionFragment() *layers.IPv4 {
	p := securityFragment(0, true, "ABCDEFGH")
	p.Id++
	return p
}

func TestIPv4HeaderRejectionAndUncountedWholeInput(t *testing.T) {
	d := NewIPv4Defragmenter()
	at := time.Unix(100, 0)
	first := securityFragment(0, true, "ABCDEFGH")
	_, err := d.DefragIPv4WithTimestamp(first, at)
	require.NoError(t, err)
	next := securityFragment(0, true, "ABCDEFGH")
	next.IHL = 6
	next.Length += 4
	next.Padding = make([]byte, 4)
	_, err = d.DefragIPv4WithTimestamp(next, at)
	require.EqualError(t, err, "defrag: conflicting IPv4 first header")
	saved := d.Snapshot()
	require.Equal(t, uint64(1), saved.Rejections.HeaderConflict)
	_, err = d.DefragIPv4WithTimestamp(nil, at)
	require.Error(t, err)
	whole := securityFragment(0, false, "WHOLE")
	whole.Version = 3
	_, err = d.DefragIPv4WithTimestamp(whole, at)
	require.Error(t, err)
	require.Equal(t, saved, d.Snapshot(), "nil and invalid whole packets preserve original counter units")
	_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "short"), at)
	require.Error(t, err)
	require.Zero(t, saved.Rejections.Malformed, "later mutations must not change a returned snapshot")
}

func TestIPv4RejectionReasonsDuplicateCompletionAndExpiry(t *testing.T) {
	d, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{StaleAge: time.Second, MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 16})
	require.NoError(t, err)
	at := time.Unix(100, 0)
	for _, now := range []time.Time{at, at.Add(time.Second - time.Nanosecond)} {
		_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "ABCDEFGH"), now)
		require.NoError(t, err)
	}
	require.Equal(t, 1, d.Snapshot().InFlightFragments)
	d.AdvanceTime(at.Add(time.Second))
	require.Zero(t, d.Snapshot().InFlightPayloadBytes)
	_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "ABCDEFGH"), at.Add(time.Second))
	require.NoError(t, err)
	out, err := d.DefragIPv4WithTimestamp(securityFragment(8, false, "I"), at.Add(time.Second))
	require.NoError(t, err)
	require.NotNil(t, out)
	s := d.Snapshot()
	require.Equal(t, uint64(1), s.ExpiredDatagrams)
	require.Equal(t, uint64(1), s.CompletedDatagrams)
	require.Zero(t, s.InFlightFragments)
	require.Zero(t, s.InFlightPayloadBytes)
	require.Zero(t, s.RejectedFragments)
	require.Equal(t, FragmentRejectionCounts{}, s.Rejections)
}
