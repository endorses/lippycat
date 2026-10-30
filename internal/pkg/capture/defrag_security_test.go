package capture

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func securityFragment(offset uint16, more bool, payload string) *layers.IPv4 {
	return createIPv4Fragment("192.0.2.1", "198.51.100.1", 123, offset, more, []byte(payload))
}

func TestIPv4ConflictsInvalidateBeforeCapacityAdmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		next func() *layers.IPv4
	}{
		{"same offset", func() *layers.IPv4 { return securityFragment(0, true, "XBCDEFGHIJKLMNOP") }},
		{"partial overlap", func() *layers.IPv4 { return securityFragment(8, true, "XJKLMNOPQRSTUVWX") }},
		{"short final", func() *layers.IPv4 { return securityFragment(8, false, "IJKL") }},
		{"same bytes different terminal status", func() *layers.IPv4 { return securityFragment(0, false, "ABCDEFGHIJKLMNOP") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{MaxDatagrams: 1, MaxFragments: 1, MaxFragmentsPerDatagram: 1, MaxPayloadBytes: 16})
			require.NoError(t, err)
			_, err = d.DefragIPv4(securityFragment(0, true, "ABCDEFGHIJKLMNOP"))
			require.NoError(t, err)
			out, err := d.DefragIPv4(tc.next())
			if tc.name == "same bytes different terminal status" {
				// A valid whole packet supersedes old incomplete fragments.
				require.NoError(t, err)
				require.NotNil(t, out)
			} else {
				require.Error(t, err)
				require.Nil(t, out)
			}
			s := d.Snapshot()
			require.Zero(t, s.InFlightDatagrams)
			require.Zero(t, s.InFlightFragments)
			require.Zero(t, s.InFlightPayloadBytes)
			require.Zero(t, s.CapacityEvictions)
		})
	}
}

func TestIPv4TerminalBoundsAreUnambiguous(t *testing.T) {
	for _, parts := range [][]*layers.IPv4{
		{securityFragment(16, false, "QRST"), securityFragment(24, false, "YZ")},
		{securityFragment(16, false, "QRST"), securityFragment(16, true, "QRSTUVWX")},
		{securityFragment(16, true, "QRSTUVWX"), securityFragment(16, false, "QRST")},
		{securityFragment(8, true, "IJKLMNOP"), securityFragment(8, false, "IJKLMNOP")},
	} {
		d := NewIPv4Defragmenter()
		_, err := d.DefragIPv4(parts[0])
		require.NoError(t, err)
		out, err := d.DefragIPv4(parts[1])
		require.ErrorContains(t, err, "terminal bounds")
		require.Nil(t, out)
		require.Zero(t, d.Snapshot().InFlightDatagrams)
		// No earlier payload can complete after conflict invalidation.
		out, err = d.DefragIPv4(securityFragment(0, true, "ABCDEFGH"))
		require.NoError(t, err)
		require.Nil(t, out)
	}
}

func TestIPv4IdenticalOverlapAndSameOffsetExtension(t *testing.T) {
	for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {2, 0, 1}, {0, 2, 1}} {
		d := NewIPv4Defragmenter()
		parts := []*layers.IPv4{
			securityFragment(0, true, "ABCDEFGH"),
			securityFragment(0, true, "ABCDEFGHIJKLMNOP"),
			securityFragment(16, false, "QRST"),
		}
		var complete *layers.IPv4
		for _, i := range order {
			out, err := d.DefragIPv4(parts[i])
			require.NoError(t, err)
			if out != nil {
				require.Nil(t, complete)
				complete = out
			}
		}
		require.NotNil(t, complete)
		require.Equal(t, []byte("ABCDEFGHIJKLMNOPQRST"), complete.Payload)
		require.Zero(t, d.Snapshot().InFlightPayloadBytes)
	}
}

func TestIPv4ExactDuplicateDoesNotRefreshOrConsumeCapacity(t *testing.T) {
	d, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{StaleAge: time.Second, MaxDatagrams: 1, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 16})
	require.NoError(t, err)
	base := time.Unix(100, 0)
	_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "ABCDEFGH"), base)
	require.NoError(t, err)
	_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "ABCDEFGH"), base.Add(time.Second-time.Nanosecond))
	require.NoError(t, err)
	require.Equal(t, 1, d.Snapshot().InFlightFragments)
	require.Equal(t, 8, d.Snapshot().InFlightPayloadBytes)
	out, err := d.DefragIPv4WithTimestamp(securityFragment(8, false, "IJKL"), base.Add(time.Second))
	require.NoError(t, err)
	require.Nil(t, out)
	require.Equal(t, uint64(1), d.Snapshot().ExpiredDatagrams)
	d.AdvanceTime(base.Add(5 * time.Second))
	_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "NEWBYTES"), base)
	require.NoError(t, err)
	d.AdvanceTime(base.Add(5*time.Second + time.Second - time.Nanosecond))
	require.Equal(t, 1, d.Snapshot().InFlightDatagrams, "backward input uses the current high-water retention clock")
	d.AdvanceTime(base.Add(6 * time.Second))
	require.Zero(t, d.Snapshot().InFlightDatagrams)
}

func TestIPv4MalformedKeyedFragmentDiscardsOldState(t *testing.T) {
	for _, mutate := range []func(*layers.IPv4){
		func(ip *layers.IPv4) { ip.Version = 6 },
		func(ip *layers.IPv4) { ip.IHL = 16 },
		func(ip *layers.IPv4) { ip.Length++ },
		func(ip *layers.IPv4) { ip.Flags |= layers.IPv4DontFragment },
		func(ip *layers.IPv4) { ip.Flags |= layers.IPv4EvilBit },
		func(ip *layers.IPv4) { ip.Payload = append(ip.Payload, 'x'); ip.Length++ },
		func(ip *layers.IPv4) { ip.Options = []layers.IPv4Option{{OptionType: 30, OptionLength: 1}} },
	} {
		d := NewIPv4Defragmenter()
		_, err := d.DefragIPv4(securityFragment(0, true, "ABCDEFGH"))
		require.NoError(t, err)
		next := securityFragment(8, true, "IJKLMNOP")
		mutate(next)
		out, err := d.DefragIPv4(next)
		require.Error(t, err)
		require.Nil(t, out)
		require.Zero(t, d.Snapshot().InFlightPayloadBytes)
		require.Equal(t, uint64(1), d.Snapshot().RejectedFragments)
	}
	d := NewIPv4Defragmenter()
	_, err := d.DefragIPv4(nil)
	require.Error(t, err)
}

func TestIPv4FirstHeaderAndRetainedBytesAreOwned(t *testing.T) {
	d := NewIPv4Defragmenter()
	first := securityFragment(0, true, "ABCDEFGH")
	first.IHL, first.Length, first.TOS, first.TTL = 6, 32, 12, 42
	first.Options = []layers.IPv4Option{{OptionType: 30, OptionLength: 4, OptionData: []byte{1, 2}}}
	_, err := d.DefragIPv4(first)
	require.NoError(t, err)
	first.Payload[0], first.Options[0].OptionData[0], first.SrcIP[0], first.TTL = 'X', 9, 9, 1
	final := securityFragment(8, false, "IJKL")
	final.TTL, final.TOS = 99, 99
	out, err := d.DefragIPv4(final)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, []byte("ABCDEFGHIJKL"), out.Payload)
	require.Equal(t, uint8(6), out.IHL)
	require.Equal(t, uint16(36), out.Length)
	require.Equal(t, uint8(42), out.TTL)
	require.Equal(t, uint8(12), out.TOS)
	require.Equal(t, []byte{1, 2}, out.Options[0].OptionData)
	require.True(t, out.SrcIP.Equal(final.SrcIP))
	final.Payload[0] = 'X'
	require.Equal(t, []byte("ABCDEFGHIJKL"), out.Payload)
}

func TestIPv4CompleteLengthUsesFirstHeaderInBothOrders(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		d := NewIPv4Defragmenter()
		first := securityFragment(0, true, "ABCDEFGH")
		first.IHL, first.Length = 15, 68
		first.Options = []layers.IPv4Option{{OptionType: 0, OptionLength: 1}}
		first.Padding = make([]byte, 39)
		last := securityFragment(65512, false, "XYZ")
		parts := []*layers.IPv4{first, last}
		if reversed {
			parts[0], parts[1] = parts[1], parts[0]
		}
		_, err := d.DefragIPv4(parts[0])
		require.NoError(t, err)
		_, err = d.DefragIPv4(parts[1])
		require.ErrorContains(t, err, "exceed maximum IP size")
		require.Zero(t, d.Snapshot().InFlightPayloadBytes)
	}
}

func TestIPv4PressureRejectsOnlyIncomingWorkAndRecovers(t *testing.T) {
	for _, cfg := range []IPv4DefragConfig{
		{MaxDatagrams: 1, MaxFragments: 3, MaxFragmentsPerDatagram: 3, MaxPayloadBytes: 24},
		{MaxDatagrams: 2, MaxFragments: 2, MaxFragmentsPerDatagram: 2, MaxPayloadBytes: 24},
		{MaxDatagrams: 2, MaxFragments: 3, MaxFragmentsPerDatagram: 3, MaxPayloadBytes: 16},
	} {
		d, err := NewIPv4DefragmenterWithConfig(cfg)
		require.NoError(t, err)
		first := securityFragment(0, true, "ABCDEFGH")
		_, err = d.DefragIPv4(first)
		require.NoError(t, err)
		// Fill a slot/byte budget without completing the original datagram.
		if cfg.MaxDatagrams != 1 {
			_, err = d.DefragIPv4(securityFragment(8, true, "IJKLMNOP"))
			require.NoError(t, err)
		}
		other := securityFragment(0, true, "OTHERDAT")
		other.Id++
		before := d.Snapshot()
		_, err = d.DefragIPv4(other)
		require.ErrorContains(t, err, "capacity exhausted")
		after := d.Snapshot()
		require.Equal(t, before.InFlightDatagrams, after.InFlightDatagrams)
		require.Equal(t, before.InFlightPayloadBytes, after.InFlightPayloadBytes)
		require.Zero(t, after.CapacityEvictions)
		whole := securityFragment(0, false, "complete")
		_, err = d.DefragIPv4(whole)
		require.NoError(t, err)
		require.Zero(t, d.Snapshot().InFlightFragments)
		_, err = d.DefragIPv4(other)
		require.NoError(t, err)
	}
}

func TestIPv4SerializerKeepsFirstHeaderPadding(t *testing.T) {
	ip := securityFragment(0, false, "data")
	ip.IHL, ip.Length = 7, 32
	ip.Options = []layers.IPv4Option{{OptionType: 0, OptionLength: 1}}
	ip.Padding = bytes.Repeat([]byte{0}, 7)
	frame := serializeSafetyIPv4(t, ip)
	require.Equal(t, byte(0x47), frame[0])
	require.Equal(t, 32, len(frame))
	require.Equal(t, []byte("data"), frame[28:])
}

func TestIPv4ReassemblySerializerMatchesStandardHeaders(t *testing.T) {
	for _, withOptions := range []bool{false, true} {
		ip := securityFragment(0, false, "payload")
		if withOptions {
			ip.IHL, ip.Length = 6, 31
			ip.Options = []layers.IPv4Option{{OptionType: 30, OptionLength: 4, OptionData: []byte{1, 2}}}
		}
		actual := serializeSafetyIPv4(t, ip)
		standard := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(standard, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(ip.Payload)))
		require.Equal(t, standard.Bytes(), actual, "ordinary headers and checksums must agree with the established serializer")
	}
}

func TestIPv4AddressRepresentationsShareOneDatagram(t *testing.T) {
	d := NewIPv4Defragmenter()
	first := securityFragment(0, true, "ABCDEFGH")
	first.SrcIP, first.DstIP = net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1")
	_, err := d.DefragIPv4(first)
	require.NoError(t, err)
	out, err := d.DefragIPv4(securityFragment(8, false, "IJKL"))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, []byte("ABCDEFGHIJKL"), out.Payload)
}

func TestIPv4RemovalReleasesHeapPayloadReferences(t *testing.T) {
	for _, cause := range []string{"completion", "expiry", "conflict", "whole"} {
		t.Run(cause, func(t *testing.T) {
			d := NewIPv4Defragmenter()
			base := time.Unix(100, 0)
			_, err := d.DefragIPv4WithTimestamp(securityFragment(0, true, "ABCDEFGH"), base)
			require.NoError(t, err)
			switch cause {
			case "completion":
				_, err = d.DefragIPv4WithTimestamp(securityFragment(8, false, "IJKL"), base)
				require.NoError(t, err)
			case "expiry":
				d.AdvanceTime(base.Add(time.Minute))
			case "conflict":
				_, err = d.DefragIPv4WithTimestamp(securityFragment(0, true, "XBCDEFGH"), base)
				require.Error(t, err)
			case "whole":
				_, err = d.DefragIPv4WithTimestamp(securityFragment(0, false, "whole"), base)
				require.NoError(t, err)
			}
			require.Zero(t, d.Snapshot().InFlightPayloadBytes)
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, retained := range d.oldest[:cap(d.oldest)] {
				require.Nil(t, retained, "unused heap capacity must release removed payloads")
			}
		})
	}
}
